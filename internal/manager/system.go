package manager

import (
	"context"
	"crypto/subtle"
	"slices"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"github.com/google/uuid"
	"github.com/hashicorp/vault/shamir"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type persisted struct {
	id          uuid.UUID
	initialized bool
	mode        string
	verifier    []byte
	threshold   int
	hashes      [][]byte
	envelope    seal.Envelope
}

type stateLock string

const (
	stateUnlocked  stateLock = ""
	stateShared    stateLock = " FOR SHARE"
	stateExclusive stateLock = " FOR UPDATE"
)

func getState(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, lock stateLock) (persisted, error) {
	query := `SELECT coalesce(setup_id,'00000000-0000-0000-0000-000000000000'), initialized,
		coalesce(mode,''), verifier, coalesce(threshold,0), share_hashes,
		kms_ciphertext, coalesce(kms_key_id,''), kms_annotations FROM system_state WHERE singleton` + string(lock)
	var state persisted
	err := db.QueryRow(ctx, query).Scan(&state.id, &state.initialized, &state.mode, &state.verifier,
		&state.threshold, &state.hashes, &state.envelope.Ciphertext, &state.envelope.KeyID, &state.envelope.Annotations)
	return state, err
}

func (m *Manager) describe(state persisted) *api.SystemStatus {
	m.keyMu.RLock()
	defer m.keyMu.RUnlock()
	mode := api.SealMode_SEAL_MODE_UNSPECIFIED
	switch state.mode {
	case "shamir":
		mode = api.SealMode_SEAL_MODE_SHAMIR
	case "kms-v2":
		mode = api.SealMode_SEAL_MODE_KMS_V2
	}
	var progress uint32
	if m.partial == state.id && time.Now().Before(m.expires) {
		progress = uint32(len(m.shares))
	}
	return &api.SystemStatus{Initialized: state.initialized, Sealed: !state.initialized || m.keyID != state.id || len(m.key) == 0,
		Mode: mode, Threshold: uint32(state.threshold), Progress: progress,
		KmsConfigured: m.kms != nil, Pending: !state.initialized && state.mode == "shamir",
		NamespaceDiscovery: m.namespaces != nil}
}

func (m *Manager) Status(ctx context.Context, _ *emptypb.Empty) (*api.SystemStatus, error) {
	state, err := getState(ctx, m.db, stateUnlocked)
	if err != nil {
		return nil, unavailable()
	}
	return m.describe(state), nil
}

func (m *Manager) Initialize(ctx context.Context, req *api.InitializeRequest) (*api.InitializeResponse, error) {
	id := uuid.New()
	key := seal.RandomKey()
	defer clear(key)
	check := seal.Verifier(id, key)
	response := &api.InitializeResponse{SetupId: id.String()}
	var state persisted
	err := m.audited(ctx, uuid.Nil, auditData{Action: "system.initialize"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.admin(ctx); err != nil {
			return err
		}
		var err error
		state, err = getState(ctx, tx, stateExclusive)
		if err != nil {
			return err
		}
		if state.initialized {
			return status.Error(codes.AlreadyExists, "already initialized")
		}
		state.id = id
		state.verifier = check[:]
		switch req.Mode {
		case api.SealMode_SEAL_MODE_SHAMIR:
			if req.Threshold < 2 || req.Shares < req.Threshold || req.Shares > 16 {
				return status.Error(codes.InvalidArgument, "require 2 <= threshold <= shares <= 16")
			}
			response.Shares, err = shamir.Split(key, int(req.Shares), int(req.Threshold))
			if err != nil {
				return err
			}
			hashes := make([][]byte, 0, len(response.Shares))
			for _, share := range response.Shares {
				digest := seal.ShareHash(id, share)
				hashes = append(hashes, digest[:])
			}
			state.mode = "shamir"
			state.threshold = int(req.Threshold)
			_, err = tx.Exec(ctx, `UPDATE system_state SET setup_id=$1,mode='shamir',verifier=$2,
				threshold=$3,share_hashes=$4 WHERE singleton`, id, check[:], req.Threshold, hashes)
			return err
		case api.SealMode_SEAL_MODE_KMS_V2:
			if m.kms == nil || req.Shares != 0 || req.Threshold != 0 {
				return status.Error(codes.FailedPrecondition, "configure the KMS socket and omit Shamir settings")
			}
			envelope, err := m.verifiedWrapping(ctx, key)
			if err != nil {
				return err
			}
			state.mode, state.threshold, state.initialized = "kms-v2", 0, true
			_, err = tx.Exec(ctx, `UPDATE system_state SET initialized=true,setup_id=$1,mode='kms-v2',
				verifier=$2,threshold=NULL,share_hashes=NULL,kms_ciphertext=$3,kms_key_id=$4,
				kms_annotations=$5 WHERE singleton`, id, check[:], envelope.Ciphertext, envelope.KeyID, envelope.Annotations)
			return err
		default:
			return status.Error(codes.InvalidArgument, "choose Shamir or KMS v2")
		}
	})
	if err != nil {
		for _, share := range response.Shares {
			clear(share)
		}
		return nil, err
	}
	if state.initialized {
		m.install(state.id, key)
	}
	response.System = m.describe(state)
	return response, nil
}

func (m *Manager) ConfirmInitialize(ctx context.Context, req *api.ConfirmInitializeRequest) (*api.SystemStatus, error) {
	defer func() {
		for _, share := range req.Shares {
			clear(share)
		}
	}()
	var state persisted
	var key []byte
	defer func() { clear(key) }()
	err := m.audited(ctx, uuid.Nil, auditData{Action: "system.confirm"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.admin(ctx); err != nil {
			return err
		}
		var err error
		state, err = getState(ctx, tx, stateExclusive)
		if err != nil {
			return err
		}
		if state.mode != "shamir" || state.initialized || state.id.String() != req.SetupId {
			return status.Error(codes.FailedPrecondition, "setup is no longer pending")
		}
		key, err = state.recoverQuorum(req.Shares)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE system_state SET initialized=true WHERE singleton")
		return err
	})
	if err != nil {
		return nil, err
	}
	m.install(state.id, key)
	state.initialized = true
	return m.describe(state), nil
}

func (s persisted) recoverQuorum(shares [][]byte) ([]byte, error) {
	if len(shares) != s.threshold {
		return nil, status.Error(codes.InvalidArgument, "submit the configured quorum")
	}
	seen := map[byte]bool{}
	for _, share := range shares {
		if !s.validShare(share) || seen[share[seal.KeySize]] {
			return nil, status.Error(codes.InvalidArgument, "invalid or duplicate share")
		}
		seen[share[seal.KeySize]] = true
	}
	key, err := shamir.Combine(shares)
	if err != nil || !s.validKey(key) {
		clear(key)
		return nil, status.Error(codes.InvalidArgument, "quorum did not recover the key")
	}
	return key, nil
}

func (m *Manager) verifiedWrapping(ctx context.Context, key []byte) (seal.Envelope, error) {
	envelope, err := m.kms.Wrap(ctx, key)
	if err != nil {
		return seal.Envelope{}, status.Error(codes.Unavailable, "KMS wrap failed")
	}
	recovered, err := m.kms.Unwrap(ctx, envelope)
	defer clear(recovered)
	if err != nil || subtle.ConstantTimeCompare(key, recovered) != 1 {
		return seal.Envelope{}, status.Error(codes.Unavailable, "KMS unwrap verification failed")
	}
	return envelope, nil
}

func (m *Manager) EnableAutoUnseal(ctx context.Context, req *api.EnableAutoUnsealRequest) (*api.SystemStatus, error) {
	defer func() {
		for _, share := range req.Shares {
			clear(share)
		}
	}()
	var state persisted
	var key []byte
	defer func() { clear(key) }()
	err := m.audited(ctx, uuid.Nil, auditData{Action: "system.enable-auto-unseal"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.admin(ctx); err != nil {
			return err
		}
		if !req.Confirm || m.kms == nil {
			return status.Error(codes.FailedPrecondition, "configure KMS and explicitly confirm the transition")
		}
		var err error
		state, err = getState(ctx, tx, stateExclusive)
		if err != nil {
			return err
		}
		if !state.initialized {
			return status.Error(codes.FailedPrecondition, "initialize the system first")
		}
		if state.mode == "kms-v2" {
			return nil // Idempotent retry after a committed transition.
		}
		key, err = state.recoverQuorum(req.Shares)
		if err != nil {
			return err
		}
		envelope, err := m.verifiedWrapping(ctx, key)
		if err != nil {
			return err
		}
		// Preserve the KEK and setup ID used by every encrypted version.
		_, err = tx.Exec(ctx, `UPDATE system_state SET mode='kms-v2',threshold=NULL,share_hashes=NULL,
			kms_ciphertext=$1,kms_key_id=$2,kms_annotations=$3 WHERE singleton`,
			envelope.Ciphertext, envelope.KeyID, envelope.Annotations)
		state.mode, state.threshold = "kms-v2", 0
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(key) != 0 {
		m.install(state.id, key)
	}
	return m.describe(state), nil
}

func (s persisted) validShare(share []byte) bool {
	if len(share) != seal.KeySize+1 {
		return false
	}
	digest := seal.ShareHash(s.id, share)
	matched := 0
	for _, accepted := range s.hashes {
		matched |= subtle.ConstantTimeCompare(digest[:], accepted)
	}
	return matched == 1
}

func (s persisted) validKey(key []byte) bool {
	if len(key) != seal.KeySize {
		return false
	}
	check := seal.Verifier(s.id, key)
	return subtle.ConstantTimeCompare(check[:], s.verifier) == 1
}

func (m *Manager) resetShares() {
	for _, share := range m.shares {
		clear(share)
	}
	clear(m.shares)
	m.partial = uuid.Nil
	m.expires = time.Time{}
}

func (m *Manager) install(generation uuid.UUID, key []byte) {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	clear(m.key)
	m.key = slices.Clone(key)
	m.keyID = generation
	m.resetShares()
}

func (m *Manager) Unseal(ctx context.Context, req *api.UnsealRequest) (*api.SystemStatus, error) {
	defer clear(req.Share)
	var state persisted
	// Hold the shard lock until the audit transaction commits so a failed submission
	// cannot count toward quorum or install an unaudited key.
	locked := false
	defer func() {
		if locked {
			m.keyMu.Unlock()
		}
	}()
	var recovered []byte
	defer func() { clear(recovered) }()
	err := m.audited(ctx, uuid.Nil, auditData{Action: "system.unseal"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.admin(ctx); err != nil {
			return err
		}
		var err error
		state, err = getState(ctx, tx, stateShared)
		if err != nil {
			return err
		}
		if !state.initialized || state.mode != "shamir" {
			return status.Error(codes.FailedPrecondition, "manual unseal requires initialized Shamir mode")
		}
		if !state.validShare(req.Share) {
			return status.Error(codes.InvalidArgument, "invalid share")
		}
		m.keyMu.Lock()
		locked = true
		if m.keyID == state.id && len(m.key) != 0 {
			return nil
		}
		m.clearKey()
		if m.partial != state.id || time.Now().After(m.expires) {
			m.resetShares()
		}
		if _, duplicate := m.shares[req.Share[seal.KeySize]]; duplicate {
			return status.Error(codes.AlreadyExists, "share already submitted")
		}
		if len(m.shares)+1 < state.threshold {
			return nil
		}
		parts := make([][]byte, 0, state.threshold)
		for _, part := range m.shares {
			parts = append(parts, part)
		}
		recovered, err = shamir.Combine(append(parts, req.Share))
		if err != nil || !state.validKey(recovered) {
			return status.Error(codes.Internal, "quorum did not recover the key")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(recovered) != 0 {
		m.key = slices.Clone(recovered)
		m.keyID = state.id
		m.resetShares()
	} else if len(m.key) == 0 {
		if m.partial == uuid.Nil {
			m.partial, m.expires = state.id, time.Now().Add(10*time.Minute)
		}
		m.shares[req.Share[seal.KeySize]] = slices.Clone(req.Share)
	}
	return &api.SystemStatus{Initialized: true, Mode: api.SealMode_SEAL_MODE_SHAMIR, Sealed: len(m.key) == 0,
		Threshold: uint32(state.threshold), Progress: uint32(len(m.shares)), KmsConfigured: m.kms != nil,
		NamespaceDiscovery: m.namespaces != nil}, nil
}

func (m *Manager) Tick(ctx context.Context) error {
	m.keyMu.Lock()
	if m.partial != uuid.Nil && time.Now().After(m.expires) {
		m.resetShares()
	}
	observedID := m.keyID
	m.keyMu.Unlock()
	state, err := getState(ctx, m.db, stateUnlocked)
	if err != nil {
		return err
	}
	m.keyMu.Lock()
	if m.keyID == observedID && (!state.initialized || state.id != m.keyID) {
		m.clearKey()
	}
	if state.mode == "kms-v2" && m.partial != uuid.Nil {
		m.resetShares()
	}
	ready := state.id == m.keyID && len(m.key) == seal.KeySize
	m.keyMu.Unlock()
	if ready || m.kms == nil || !state.initialized || state.mode != "kms-v2" {
		return nil
	}
	key, err := m.kms.Unwrap(ctx, state.envelope)
	defer clear(key)
	if err != nil || !state.validKey(key) {
		return status.Error(codes.Unavailable, "KMS recovery failed")
	}
	m.install(state.id, key)
	return nil
}
