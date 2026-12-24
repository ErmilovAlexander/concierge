package manager

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Identity struct {
	Principal string
	Namespace string
	Groups    []string
}

type identityKey struct{}

type NamespaceSource interface {
	ListNamespaces(context.Context, string) ([]string, string, error)
	ActiveNamespace(context.Context, string) (bool, error)
}

func WithIdentity(ctx context.Context, identity Identity) context.Context {
	return context.WithValue(ctx, identityKey{}, identity)
}

func Actor(ctx context.Context) Identity {
	identity, _ := ctx.Value(identityKey{}).(Identity)
	return identity
}

type Manager struct {
	api.UnimplementedManagerServer
	db               *pgxpool.Pool
	namespaces       NamespaceSource
	suite            seal.Suite
	kms              seal.KMS
	admins           map[string]bool
	source           string
	auditDestination string
	auditPolicy      AuditExportPolicy
	securityMu       sync.Mutex
	securityWindow   time.Time
	securityAttempts int
	securityAudit    *prometheus.CounterVec
	output           io.Writer
	logMu            sync.Mutex
	ops              *prometheus.CounterVec
	keyMu            sync.RWMutex
	key              []byte
	keyID            uuid.UUID
	shares           map[byte][]byte
	partial          uuid.UUID
	expires          time.Time
}

func New(db *pgxpool.Pool, suite seal.Suite, kms seal.KMS, adminSubjects []string, auditSource string, output io.Writer,
	registry prometheus.Registerer, namespaces NamespaceSource) *Manager {
	m := &Manager{db: db, suite: suite, kms: kms, admins: map[string]bool{}, source: auditSource, output: output,
		shares: map[byte][]byte{}, namespaces: namespaces}
	for _, subject := range adminSubjects {
		m.admins["oidc:"+subject] = true
	}
	m.ops = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "secret_manager_operations_total",
		Help: "Audited operations by action and result.",
	}, []string{"action", "outcome"})
	registry.MustRegister(m.ops)
	m.securityAudit = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "secret_manager_security_rejections_total", Help: "Rejected authentication or ingress requests by security channel and audit result.",
	}, []string{"channel", "audit"})
	registry.MustRegister(m.securityAudit)
	return m
}

func (m *Manager) IsAdmin(actor Identity) bool { return m.admins[actor.Principal] }

// SetAuditDestination is called once before the servers start handling requests.
func (m *Manager) SetAuditDestination(destination string) { m.auditDestination = destination }

func (m *Manager) SetAuditExportPolicy(policy AuditExportPolicy) { m.auditPolicy = policy }

func (m *Manager) admin(ctx context.Context) error {
	if !m.IsAdmin(Actor(ctx)) {
		return status.Error(codes.PermissionDenied, "administrator required")
	}
	return nil
}

func (m *Manager) Ready() bool {
	m.keyMu.RLock()
	defer m.keyMu.RUnlock()
	return len(m.key) == seal.KeySize
}

func (m *Manager) ReadyForData(ctx context.Context) bool {
	if !m.Ready() {
		return false
	}
	var generation uuid.UUID
	err := m.db.QueryRow(ctx, "SELECT setup_id FROM system_state WHERE singleton AND initialized").Scan(&generation)
	m.keyMu.RLock()
	defer m.keyMu.RUnlock()
	return err == nil && generation == m.keyID && len(m.key) == seal.KeySize
}

func (m *Manager) withKey(ctx context.Context, tx pgx.Tx, fn func(uuid.UUID, []byte) error) error {
	if !m.Ready() {
		return status.Error(codes.FailedPrecondition, "replica is sealed")
	}
	var generation uuid.UUID
	// Keep the generation stable until the caller commits its operation and audit.
	err := tx.QueryRow(ctx, "SELECT setup_id FROM system_state WHERE singleton AND initialized FOR SHARE").Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return status.Error(codes.FailedPrecondition, "system is not initialized")
	}
	if err != nil {
		return unavailable()
	}
	m.keyMu.RLock()
	defer m.keyMu.RUnlock()
	if len(m.key) != seal.KeySize || generation != m.keyID {
		return status.Error(codes.FailedPrecondition, "replica is sealed")
	}
	return fn(generation, m.key)
}

func (m *Manager) clearKey() {
	clear(m.key)
	m.key = nil
	m.keyID = uuid.Nil
}

func (m *Manager) Close() {
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	m.clearKey()
	m.resetShares()
}

type auditData struct {
	Action    string `json:"action"`
	Principal string `json:"principal"`
	Project   string `json:"projectId,omitempty"`
	Name      string `json:"name,omitempty"`
	Version   uint64 `json:"version,omitempty"`
	Outcome   string `json:"outcome"`
}

type cloudEvent struct {
	SpecVersion string    `json:"specversion"`
	ID          string    `json:"id"`
	Source      string    `json:"source"`
	Type        string    `json:"type"`
	Time        time.Time `json:"time"`
	ContentType string    `json:"datacontenttype"`
	Data        auditData `json:"data"`
}

func (m *Manager) audited(ctx context.Context, project uuid.UUID, audit auditData, fn func(pgx.Tx, *auditData) error) error {
	tx, err := m.db.Begin(ctx)
	if err != nil {
		return unavailable()
	}
	defer storage.Rollback(tx)
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return unavailable()
	}
	defer storage.Rollback(savepoint)
	operation := fn(savepoint, &audit)
	if operation != nil {
		if err := savepoint.Rollback(ctx); err != nil {
			return unavailable()
		}
		if _, ok := status.FromError(operation); !ok {
			operation = status.Error(codes.Internal, "operation failed")
		}
	} else if err := savepoint.Commit(ctx); err != nil {
		return unavailable()
	}

	audit.Principal = Actor(ctx).Principal
	audit.Outcome = status.Code(operation).String()
	var projectID any
	if project != uuid.Nil {
		projectID = project
		audit.Project = project.String()
	}
	id := uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	envelope := cloudEvent{"1.0", id.String(), m.source, "io.secretmanager." + audit.Action,
		now, "application/json", audit}
	event, err := json.Marshal(envelope)
	if err != nil {
		return status.Error(codes.Internal, "encode audit event")
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit_logs(recorded_at,event_id,project_id,principal,action,secret_name,outcome,event)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, now, id, projectID, audit.Principal, audit.Action, audit.Name, audit.Outcome, event)
	if err != nil {
		return unavailable()
	}
	if m.auditDestination != "" && m.auditPolicy.selected(audit) {
		payload := event
		if m.auditPolicy.Detail == "minimal" {
			envelope.Data.Principal, envelope.Data.Name, envelope.Data.Version = "", "", 0
			payload, err = json.Marshal(envelope)
			if err != nil {
				return status.Error(codes.Internal, "encode audit export event")
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_outbox (id,destination,event) VALUES ($1,$2,$3)`, id, m.auditDestination, payload); err != nil {
			return unavailable()
		}
	}
	if tx.Commit(ctx) != nil {
		return unavailable()
	}
	m.ops.WithLabelValues(audit.Action, audit.Outcome).Inc()
	m.logMu.Lock()
	defer m.logMu.Unlock()
	_, _ = m.output.Write(append(event, '\n'))
	return operation
}

func unavailable() error { return status.Error(codes.Unavailable, "storage or audit unavailable") }

func (m *Manager) authorize(ctx context.Context, tx pgx.Tx, project uuid.UUID, role api.Role) error {
	return m.authorizePath(ctx, tx, project, "", role)
}

func (m *Manager) authorizePath(ctx context.Context, tx pgx.Tx, project uuid.UUID, path string, role api.Role) error {
	return m.authorizeProject(ctx, tx, project, path, role, path != "")
}

func (m *Manager) authorizeProject(ctx context.Context, tx pgx.Tx, project uuid.UUID, path string, role api.Role, active bool) error {
	actor := Actor(ctx)
	if actor.Principal == "" {
		return status.Error(codes.Unauthenticated, "credential required")
	}
	var namespace string
	err := tx.QueryRow(ctx, "SELECT namespace FROM projects WHERE id=$1", project).Scan(&namespace)
	if errors.Is(err, pgx.ErrNoRows) {
		if m.IsAdmin(actor) {
			return status.Error(codes.NotFound, "project not found")
		}
		return status.Error(codes.PermissionDenied, "project access denied")
	}
	if err != nil {
		return err
	}
	if m.IsAdmin(actor) {
		if active {
			return ensureActiveProject(ctx, tx, project)
		}
		return nil
	}
	if actor.Namespace != "" && actor.Namespace != namespace {
		return status.Error(codes.PermissionDenied, "project access denied")
	}
	principals := actor.principals()
	var granted int16
	err = tx.QueryRow(ctx, `SELECT role FROM project_grants WHERE project_id=$1 AND principal=ANY($2::text[])
		ORDER BY role DESC LIMIT 1 FOR SHARE`, project, principals).Scan(&granted)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if granted >= int16(role) && (path == "" || strings.HasPrefix(path, "kv/") || granted == int16(api.Role_ROLE_ADMIN)) {
		if active {
			return ensureActiveProject(ctx, tx, project)
		}
		return nil
	}
	if path != "" {
		err = tx.QueryRow(ctx, `SELECT role FROM path_grants WHERE project_id=$1 AND principal=ANY($2::text[]) AND path=$3
			ORDER BY role DESC LIMIT 1 FOR SHARE`, project, principals, path).Scan(&granted)
		if err == nil && granted >= int16(role) {
			if active {
				return ensureActiveProject(ctx, tx, project)
			}
			return nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	return status.Error(codes.PermissionDenied, "project access denied")
}

func ValidPrincipal(p string) bool {
	if len(p) > 512 || strings.ContainsAny(p, "\x00\r\n\t ") {
		return false
	}
	for _, prefix := range []string{"oidc:", "k8s:", "spiffe://"} {
		if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
			return true
		}
	}
	return validGroupPrincipal(p)
}
