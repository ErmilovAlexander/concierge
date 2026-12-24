package manager

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const VaultTokenTTL = 5 * time.Minute
const tokenPrefix = "cns."

type VaultSession struct {
	Token     string
	Accessor  string
	Project   string
	Principal string
	JWT       []byte
	ExpiresAt time.Time
}

func (m *Manager) IssueVaultSession(ctx context.Context, role string, jwt []byte) (VaultSession, error) {
	project, err := projectID(role)
	if err != nil {
		return VaultSession{}, err
	}
	actor := Actor(ctx)
	if actor.Namespace == "" || !strings.HasPrefix(actor.Principal, "k8s:") {
		return VaultSession{}, status.Error(codes.PermissionDenied, "Kubernetes identity required")
	}
	random := seal.RandomKey()
	defer clear(random)
	session := uuid.New()
	digest := sha256.Sum256(random)
	expires := time.Now().UTC().Truncate(time.Second).Add(VaultTokenTTL)
	err = m.audited(ctx, project, auditData{Action: "vault.login"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorizeVaultLogin(ctx, tx, project); err != nil {
			return err
		}
		if err := ensureActiveProject(ctx, tx, project); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(generation uuid.UUID, key []byte) error {
			ciphertext, wrapped, err := m.suite.Encrypt(key, jwt, project, session, 1)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "DELETE FROM vault_client_tokens WHERE expires_at <= now()"); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO vault_client_tokens
				(id,token_hash,project_id,principal,encryption_suite,encrypted_jwt,wrapped_dek,expires_at,kek_id)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, session, digest[:], project, actor.Principal,
				string(m.suite), ciphertext, wrapped, expires, generation)
			return err
		})
	})
	if err != nil {
		return VaultSession{}, err
	}
	return VaultSession{Token: tokenPrefix + base64.RawURLEncoding.EncodeToString(random), Accessor: session.String(),
		Project: project.String(), Principal: actor.Principal, ExpiresAt: expires}, nil
}

func (m *Manager) authorizeVaultLogin(ctx context.Context, tx pgx.Tx, project uuid.UUID) error {
	err := m.authorize(ctx, tx, project, api.Role_ROLE_READER)
	if status.Code(err) != codes.PermissionDenied {
		return err
	}
	actor := Actor(ctx)
	var hasPath int
	err = tx.QueryRow(ctx, `SELECT 1 FROM path_grants g JOIN projects p ON p.id=g.project_id
		WHERE g.project_id=$1 AND p.namespace=$2 AND g.principal=$3
		  AND (g.path LIKE 'kv/%' OR g.path LIKE 'transit/%' OR g.path LIKE 'credentials/%' OR g.path=$4)
		LIMIT 1 FOR SHARE OF g`, project, actor.Namespace, actor.Principal, DatabasePath).Scan(&hasPath)
	if errors.Is(err, pgx.ErrNoRows) {
		return status.Error(codes.PermissionDenied, "project access denied")
	}
	return err
}

func tokenDigest(token string) ([32]byte, error) {
	raw, ok := strings.CutPrefix(token, tokenPrefix)
	if !ok || len(raw) != base64.RawURLEncoding.EncodedLen(seal.KeySize) {
		return [32]byte{}, status.Error(codes.Unauthenticated, "invalid client token")
	}
	bytes, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return [32]byte{}, status.Error(codes.Unauthenticated, "invalid client token")
	}
	defer clear(bytes)
	return sha256.Sum256(bytes), nil
}

func (m *Manager) OpenVaultSession(ctx context.Context, token string) (VaultSession, error) {
	digest, err := tokenDigest(token)
	if err != nil {
		return VaultSession{}, err
	}
	tx, err := m.db.Begin(ctx)
	if err != nil {
		return VaultSession{}, unavailable()
	}
	defer storage.Rollback(tx)
	var session VaultSession
	err = m.withKey(ctx, tx, func(generation uuid.UUID, key []byte) error {
		var id, project, keyID uuid.UUID
		var suite string
		var ciphertext, wrapped []byte
		err := tx.QueryRow(ctx, `SELECT id,project_id,principal,encryption_suite,encrypted_jwt,wrapped_dek,expires_at,kek_id
			FROM vault_client_tokens WHERE token_hash=$1 AND expires_at>now()`, digest[:]).
			Scan(&id, &project, &session.Principal, &suite, &ciphertext, &wrapped, &session.ExpiresAt, &keyID)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && keyID != generation) {
			return status.Error(codes.Unauthenticated, "expired or revoked client token")
		}
		if err != nil {
			return unavailable()
		}
		session.JWT, err = seal.Suite(suite).Decrypt(key, ciphertext, wrapped, project, id, 1)
		if err != nil {
			return status.Error(codes.Internal, "failed to open client session")
		}
		session.Accessor, session.Project = id.String(), project.String()
		return nil
	})
	if err != nil {
		clear(session.JWT)
		return VaultSession{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		clear(session.JWT)
		return VaultSession{}, unavailable()
	}
	return session, nil
}

func (m *Manager) RevokeVaultSession(ctx context.Context, token string) error {
	digest, err := tokenDigest(token)
	if err != nil {
		return err
	}
	if _, err := m.db.Exec(ctx, "DELETE FROM vault_client_tokens WHERE token_hash=$1", digest[:]); err != nil {
		return unavailable()
	}
	return nil
}
