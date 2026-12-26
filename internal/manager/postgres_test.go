package manager

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestPostgresLifecycle(t *testing.T) {
	dsn := os.Getenv("MANAGER_TEST_DSN")
	if dsn == "" {
		t.Skip("set MANAGER_TEST_DSN to an empty TLS-enabled test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := storage.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	newReplica := func(suite seal.Suite) *Manager {
		instance := New(pool, suite, nil, []string{"test-admin"}, "urn:smoke-test", io.Discard, prometheus.NewRegistry(), nil)
		t.Cleanup(instance.Close)
		return instance
	}
	first, second := newReplica(seal.AES), newReplica(seal.GOST)
	admin := WithIdentity(ctx, Identity{Principal: "oidc:test-admin"})
	workload := WithIdentity(ctx, Identity{Principal: "k8s:team:app", Namespace: "team"})
	other := WithIdentity(ctx, Identity{Principal: "k8s:other:app", Namespace: "other"})
	initialized, err := first.Initialize(admin, &api.InitializeRequest{Mode: api.SealMode_SEAL_MODE_SHAMIR, Shares: 3, Threshold: 2})
	if err != nil || len(initialized.Shares) != 3 {
		t.Fatalf("initialize: %v", err)
	}
	parts := initialized.Shares
	defer func() {
		for _, part := range parts {
			clear(part)
		}
	}()
	if _, err := first.ConfirmInitialize(admin, &api.ConfirmInitializeRequest{SetupId: initialized.SetupId,
		Shares: [][]byte{append([]byte(nil), parts[0]...), append([]byte(nil), parts[1]...)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := second.Unseal(admin, &api.UnsealRequest{Share: append([]byte(nil), parts[1]...)}); err != nil {
		t.Fatal(err)
	}
	if state, err := second.Unseal(admin, &api.UnsealRequest{Share: append([]byte(nil), parts[2]...)}); err != nil || state.Sealed {
		t.Fatalf("unseal another replica: %v", err)
	}
	project, err := first.CreateProject(admin, &api.CreateProjectRequest{
		Project: &api.Project{Name: "test-app", Environment: "dev", Namespace: "team"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, principal := range []string{"k8s:team:app", "k8s:other:app"} {
		if _, err := first.SetGrant(admin, &api.SetGrantRequest{ProjectId: project.Id,
			Grant: &api.Grant{Principal: principal, Role: api.Role_ROLE_READER}}); err != nil {
			t.Fatal(err)
		}
	}
	write := func(instance *Manager, value string, expected uint64) *api.Version {
		version, err := instance.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id,
			Name: "password", Value: []byte(value), ExpectedVersion: &expected})
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	if a, b := write(first, "old-data", 0), write(second, "new-data", 1); a.EncryptionSuite != string(seal.AES) ||
		b.EncryptionSuite != string(seal.GOST) {
		t.Fatalf("algorithm metadata: %s vs %s", a.EncryptionSuite, b.EncryptionSuite)
	}
	read := func(instance *Manager, authenticated context.Context, version uint64) (*api.SecretValue, error) {
		return instance.ReadSecret(authenticated, &api.ReadSecretRequest{ProjectId: project.Id, Name: "password", Version: version})
	}
	for _, check := range []struct {
		instance *Manager
		version  uint64
		value    string
	}{{first, 0, "new-data"}, {second, 1, "old-data"}} {
		value, err := read(check.instance, workload, check.version)
		if err != nil || string(value.Value) != check.value {
			t.Fatalf("cross-suite read: %v", err)
		}
	}
	if _, err := read(second, other, 0); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("namespace isolation: %v", err)
	}
	rollback, err := second.Rollback(admin, &api.RollbackRequest{ProjectId: project.Id, Name: "password", Version: 1})
	if err != nil || rollback.Number != 3 || rollback.RolledBackFrom != 1 || rollback.EncryptionSuite != string(seal.GOST) {
		t.Fatalf("rollback: %v", err)
	}
	if value, err := read(first, workload, 0); err != nil || string(value.Value) != "old-data" {
		t.Fatalf("rolled-back value: %v", err)
	}
	page, err := first.ListVersions(workload, &api.SecretRef{ProjectId: project.Id, Name: "password", Limit: 2})
	if err != nil || len(page.Versions) != 2 || page.NextBeforeVersion != 2 {
		t.Fatalf("version pagination: %v", err)
	}
	next, err := first.ListVersions(workload, &api.SecretRef{ProjectId: project.Id, Name: "password", BeforeVersion: 2, Limit: 2})
	if err != nil || len(next.Versions) != 1 || next.Versions[0].Number != 1 || next.NextBeforeVersion != 0 {
		t.Fatalf("version pagination continuation: %v", err)
	}
	audit, err := first.SearchAudit(admin, &api.SearchAuditRequest{ProjectId: project.Id, Action: "secret.read"})
	if err != nil || len(audit.Events) != 4 {
		t.Fatalf("read audit count: %v", err)
	}
	for _, event := range audit.Events {
		if strings.Contains(event.CloudeventJson, "old-data") || strings.Contains(event.CloudeventJson, "new-data") {
			t.Fatal("plaintext in audit")
		}
	}
	scoped := WithIdentity(ctx, Identity{Principal: "k8s:team:scoped", Namespace: "team"})
	if err := first.ChangePathGrant(admin, project.Id, PathGrant{Principal: Actor(scoped).Principal, Path: "kv/password", Role: "ROLE_READER"}, false); err != nil {
		t.Fatal(err)
	}
	if value, err := read(second, scoped, 1); err != nil || string(value.Value) != "old-data" {
		t.Fatalf("scoped client cannot read allowed path: %v", err)
	}
	if _, err := second.ReadSecret(scoped, &api.ReadSecretRequest{ProjectId: project.Id, Name: "private"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("scoped client received another path: %v", err)
	}
	if result, err := second.ListSecrets(scoped, &api.ListSecretsRequest{ProjectId: project.Id}); err != nil || len(result.Secrets) != 1 {
		t.Fatalf("scoped listing: %v", err)
	}
	if err := first.UseEngine(scoped, project.Id, DatabasePath, "test.database", func(context.Context) error { return nil }); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("static permission authorized database engine: %v", err)
	}
	scopedSession, err := second.IssueVaultSession(scoped, project.Id, []byte("scoped-fixture-token"))
	if err != nil {
		t.Fatalf("exact KV grant cannot open Vault session: %v", err)
	}
	if err := second.RevokeVaultSession(ctx, scopedSession.Token); err != nil {
		t.Fatal(err)
	}
	databaseOnly := WithIdentity(ctx, Identity{Principal: "k8s:team:database-only", Namespace: "team"})
	if err := first.ChangePathGrant(admin, project.Id, PathGrant{Principal: Actor(databaseOnly).Principal, Path: DatabasePath, Role: "ROLE_READER"}, false); err != nil {
		t.Fatal(err)
	}
	databaseSession, err := second.IssueVaultSession(databaseOnly, project.Id, []byte("fixture"))
	if err != nil {
		t.Fatalf("database-only permission could not open a Vault session: %v", err)
	}
	if _, err := second.ReadSecret(databaseOnly, &api.ReadSecretRequest{ProjectId: project.Id, Name: "password"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("database-only permission could read KV: %v", err)
	}
	if err := second.RevokeVaultSession(ctx, databaseSession.Token); err != nil {
		t.Fatal(err)
	}
	// Force audit insertion to fail and check that the secret update rolls back.
	if _, err := pool.Exec(ctx, "ALTER TABLE audit_logs ADD CONSTRAINT block_write CHECK (action <> 'secret.write') NOT VALID"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(context.Background(), "ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS block_write")
	}()
	if _, err := second.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id, Name: "password", Value: []byte("blocked")}); status.Code(err) != codes.Unavailable {
		t.Fatalf("audit failure handling: %v", err)
	}
	var current int
	if err := pool.QueryRow(ctx, "SELECT current_version FROM secrets WHERE project_id=$1 AND name=$2", project.Id, "password").
		Scan(&current); err != nil || current != 3 {
		t.Fatal(fmt.Errorf("audit failure committed the update: version=%d, error=%v", current, err))
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE audit_logs DROP CONSTRAINT block_write"); err != nil {
		t.Fatal(err)
	}
	t.Run("version lifecycle", func(t *testing.T) {
		const name = "version-lifecycle"
		version, err := first.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id, Name: name, Value: []byte("temporary")})
		if err != nil {
			t.Fatal(err)
		}
		change := &api.SecretVersionRequest{ProjectId: project.Id, Name: name, Version: version.Number}
		if _, err := first.DestroyVersion(workload, change); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("reader destroyed a version: %v", err)
		}
		if deleted, err := first.DeleteVersion(admin, change); err != nil || deleted.DeletedAt == nil || deleted.Destroyed {
			t.Fatalf("soft delete: %v", err)
		}
		if _, err := second.ReadSecret(workload, &api.ReadSecretRequest{ProjectId: project.Id, Name: name}); status.Code(err) != codes.NotFound {
			t.Fatalf("soft-deleted latest version was readable: %v", err)
		}
		if _, err := second.Rollback(admin, &api.RollbackRequest{ProjectId: project.Id, Name: name, Version: version.Number}); status.Code(err) != codes.NotFound {
			t.Fatalf("soft-deleted version could be rolled back: %v", err)
		}
		if restored, err := second.RestoreVersion(admin, change); err != nil || restored.DeletedAt != nil {
			t.Fatalf("restore: %v", err)
		}
		if actual, err := first.ReadSecret(workload, &api.ReadSecretRequest{ProjectId: project.Id, Name: name}); err != nil || string(actual.Value) != "temporary" {
			t.Fatalf("restored value unavailable: %v", err)
		}
		if destroyed, err := first.DestroyVersion(admin, change); err != nil || !destroyed.Destroyed || destroyed.DeletedAt == nil {
			t.Fatalf("destroy: %v", err)
		}
		if _, err := second.RestoreVersion(admin, change); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("destroyed version restored: %v", err)
		}
		list, err := first.ListVersions(workload, &api.SecretRef{ProjectId: project.Id, Name: name})
		if err != nil || len(list.Versions) != 1 || !list.Versions[0].Destroyed {
			t.Fatalf("destroyed version missing from metadata: %v", err)
		}
		var removed bool
		err = pool.QueryRow(ctx, `SELECT v.ciphertext IS NULL AND v.wrapped_dek IS NULL
			FROM secret_versions v JOIN secrets s ON s.id=v.secret_id WHERE s.project_id=$1 AND s.name=$2`, project.Id, name).Scan(&removed)
		if err != nil || !removed {
			t.Fatalf("destroyed payload retained: %v", err)
		}
	})
	t.Run("transit rotation and scope", func(t *testing.T) {
		const name = "payments"
		if _, err := first.TransitKey(admin, project.Id, name, "create"); err != nil {
			t.Fatal(err)
		}
		if _, err := second.TransitKey(admin, project.Id, name, "create"); err != nil {
			t.Fatal(err)
		}
		for _, operation := range []string{"encrypt", "decrypt"} {
			if err := first.ChangePathGrant(admin, project.Id, PathGrant{Principal: Actor(scoped).Principal,
				Path: "transit/" + operation + "/" + name, Role: "ROLE_READER"}, false); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := first.TransitEncrypt(workload, project.Id, name, []byte("fixture"), 0); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("KV project reader can encrypt via Transit: %v", err)
		}
		v1, err := second.TransitEncrypt(scoped, project.Id, name, []byte("fixture"), 0)
		if err != nil || !strings.HasPrefix(v1, "vault:v1:") {
			t.Fatalf("encrypt v1: %v", err)
		}
		if twin, err := first.TransitEncrypt(scoped, project.Id, name, []byte("fixture"), 0); err != nil || twin == v1 {
			t.Fatalf("fresh nonce: %v", err)
		}
		if rotated, err := first.TransitKey(admin, project.Id, name, "rotate"); err != nil || rotated.LatestVersion != 2 {
			t.Fatalf("rotate: %v", err)
		}
		if v2, err := second.TransitEncrypt(scoped, project.Id, name, []byte("fixture"), 0); err != nil || !strings.HasPrefix(v2, "vault:v2:") {
			t.Fatalf("new key version: %v", err)
		}
		if clear, err := first.TransitDecrypt(scoped, project.Id, name, v1); err != nil || string(clear) != "fixture" {
			t.Fatalf("decrypt pre-rotation ciphertext: %v", err)
		}
		if _, err := first.TransitDecrypt(scoped, project.Id, name, strings.Replace(v1, "vault:v1:", "vault:v2:", 1)); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("substituted key version accepted: %v", err)
		}
	})
	t.Run("audit export transaction", func(t *testing.T) {
		var attempts atomic.Int32
		collector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/cloudevents+json" || r.Header.Get("Idempotency-Key") == "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer collector.Close()
		ca := filepath.Join(t.TempDir(), "collector.crt")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: collector.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		export, err := storage.NewAuditExporter(pool, collector.URL, ca, "", prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		first.SetAuditDestination(export.Destination())
		defer first.SetAuditDestination("")
		if _, err := read(first, workload, 0); err != nil {
			t.Fatal(err)
		}
		var matches int
		err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_outbox o JOIN audit_logs a ON a.event_id=o.id
			WHERE o.destination=$1 AND o.event=a.event`, export.Destination()).Scan(&matches)
		if err != nil || matches != 1 {
			t.Fatalf("audit event and outbox disagree: %d / %v", matches, err)
		}
		exportCtx, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		done := make(chan struct{})
		go func() { defer close(done); export.Run(exportCtx) }()
		defer func() { stop(); <-done }()
		for exportCtx.Err() == nil {
			var remaining bool
			if err := pool.QueryRow(exportCtx, `SELECT EXISTS(SELECT 1 FROM audit_outbox WHERE destination=$1)`, export.Destination()).Scan(&remaining); err == nil && !remaining {
				if attempts.Load() != 2 {
					t.Fatalf("expected retry after rejection, got %d attempts", attempts.Load())
				}
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("accepted event was not removed from the outbox")
	})
	if t.Failed() {
		return
	}

	t.Run("Group grant and project suspension across replicas", func(t *testing.T) {
		group, ok := GroupPrincipal("Operations / Release")
		if !ok {
			t.Fatal("expected a valid group")
		}
		member := WithIdentity(ctx, Identity{Principal: "oidc:engineer", Groups: []string{group}})
		if err := first.ChangePathGrant(admin, project.Id, PathGrant{Principal: group, Path: "kv/password", Role: "ROLE_READER"}, false); err != nil {
			t.Fatal(err)
		}
		projects, err := second.ListProjects(member, &emptypb.Empty{})
		if err != nil || len(projects.Projects) != 1 || projects.Projects[0].Id != project.Id {
			t.Fatalf("group exact path project visibility: %v / %v", projects, err)
		}
		if _, err := read(second, member, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := second.ReadSecret(member, &api.ReadSecretRequest{ProjectId: project.Id, Name: "different-path"}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("group exact path escaped: %v", err)
		}
		suspended := true
		toggle := &api.SetProjectSuspensionRequest{ProjectId: project.Id, Suspended: &suspended}
		if _, err := first.SetProjectSuspension(member, toggle); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("ordinary reader changed suspension: %v", err)
		}
		if _, err := first.SetGrant(admin, &api.SetGrantRequest{ProjectId: project.Id, Grant: &api.Grant{Principal: group, Role: api.Role_ROLE_ADMIN}}); err != nil {
			t.Fatal(err)
		}
		paused, err := first.SetProjectSuspension(member, toggle)
		if err != nil || paused.SuspendedAt == nil {
			t.Fatalf("project suspension by group admin: %v / %v", paused, err)
		}
		if _, err := read(second, workload, 0); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("another replica returned a suspended secret: %v", err)
		}
		if _, err := second.IssueVaultSession(workload, project.Id, []byte("fixture")); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("suspended project issued a Vault session: %v", err)
		}
		if _, err := second.SearchAudit(member, &api.SearchAuditRequest{ProjectId: project.Id}); err != nil {
			t.Fatalf("audit access during suspension: %v", err)
		}
		if _, err := second.SearchAudit(member, &api.SearchAuditRequest{}); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("project group escalated to system audit: %v", err)
		}
		suspended = false
		resumed, err := second.SetProjectSuspension(member, toggle)
		if err != nil || resumed.SuspendedAt != nil {
			t.Fatalf("resume: %v / %v", resumed, err)
		}
		if _, err := read(first, workload, 0); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("KV expiration and audit policy", func(t *testing.T) {
		destination := "https://siem.example.invalid/events"
		first.SetAuditDestination(destination)
		first.SetAuditExportPolicy(AuditExportPolicy{
			Detail: "minimal", IncludeProjects: []string{project.Id}, IncludeOutcomes: []string{"OK"},
			IncludeActions: []string{"secret.write", "secret.read"}, ExcludeActions: []string{"secret.read"},
		})
		defer first.SetAuditDestination("")
		defer first.SetAuditExportPolicy(AuditExportPolicy{})

		version, err := first.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id, Name: "short-lived", Value: []byte("fixture"), TtlSeconds: 30})
		if err != nil || version.ExpiresAt == nil {
			t.Fatalf("TTL write: %v / %v", version, err)
		}
		rolled, err := first.Rollback(admin, &api.RollbackRequest{ProjectId: project.Id, Name: "short-lived", Version: version.Number})
		if err != nil || rolled.ExpiresAt == nil || !rolled.ExpiresAt.AsTime().Equal(version.ExpiresAt.AsTime()) {
			t.Fatalf("rollback changed TTL: %v / %v", rolled, err)
		}
		shortRef := &api.ReadSecretRequest{ProjectId: project.Id, Name: "short-lived"}
		if _, err := first.ReadSecret(workload, shortRef); err != nil {
			t.Fatal(err)
		}
		var local, exported []byte
		var queued, localRead int
		if err := pool.QueryRow(ctx, `SELECT a.event,o.event FROM audit_outbox o JOIN audit_logs a ON a.event_id=o.id
			WHERE o.destination=$1 AND a.action='secret.write'`, destination).Scan(&local, &exported); err != nil {
			t.Fatal(err)
		}
		var source, target cloudEvent
		if json.Unmarshal(local, &source) != nil || json.Unmarshal(exported, &target) != nil ||
			source.Data.Principal != "oidc:test-admin" || source.Data.Name != "short-lived" || source.Data.Version != 1 ||
			target.Data.Principal != "" || target.Data.Name != "" || target.Data.Version != 0 || target.ID != source.ID ||
			target.Data.Project != project.Id || target.Data.Outcome != "OK" {
			t.Fatalf("unexpected authoritative event or redacted export: %s / %s", local, exported)
		}
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_outbox WHERE destination=$1),
			(SELECT count(*) FROM audit_logs WHERE project_id=$2 AND action='secret.read' AND secret_name='short-lived')`,
			destination, project.Id).Scan(&queued, &localRead); err != nil || queued != 1 || localRead != 1 {
			t.Fatalf("export exclusion changed local audit: %d / %d / %v", queued, localRead, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE secret_versions v SET expires_at=clock_timestamp()-interval '1 second'
			FROM secrets s WHERE v.secret_id=s.id AND s.project_id=$1 AND s.name='short-lived'`, project.Id); err != nil {
			t.Fatal(err)
		}
		if _, err := second.ReadSecret(workload, shortRef); status.Code(err) != codes.NotFound {
			t.Fatalf("expired version remained readable: %v", err)
		}
		if _, err := second.Rollback(admin, &api.RollbackRequest{ProjectId: project.Id, Name: shortRef.Name, Version: version.Number}); status.Code(err) != codes.NotFound {
			t.Fatalf("expired version restored through rollback: %v", err)
		}
	})
	t.Run("System audit records authentication rejection", func(t *testing.T) {
		first.AuditSecurityRejection(ctx, "http", status.Error(codes.Unauthenticated, "private provider message"))
		out, err := first.SearchAudit(admin, &api.SearchAuditRequest{Action: "security.reject.http", Outcome: "Unauthenticated"})
		if err != nil || len(out.Events) != 1 || strings.Contains(out.Events[0].CloudeventJson, "private provider message") {
			t.Fatalf("authentication audit response: %v / %v", out, err)
		}
	})
	if t.Failed() {
		return
	}

	first.Close()
	restarted := newReplica(seal.AES)
	if value, err := read(restarted, workload, 0); value != nil || status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("restarted replica returned a secret before unseal: %v", err)
	}
	if value, err := read(second, workload, 0); err != nil || string(value.Value) != "old-data" {
		t.Fatalf("replica with an active key failed to serve the same version: %v", err)
	}

	const fixtureJWT = "verified-service-account-token"
	if _, err := second.IssueVaultSession(other, project.Id, []byte(fixtureJWT)); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-namespace operator login: %v", err)
	}
	session, err := second.IssueVaultSession(workload, project.Id, []byte(fixtureJWT))
	if err != nil {
		t.Fatalf("issue operator token: %v", err)
	}
	if _, err := restarted.OpenVaultSession(ctx, session.Token); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("sealed replica accepted operator token: %v", err)
	}
	if _, err := restarted.Unseal(admin, &api.UnsealRequest{Share: append([]byte(nil), parts[0]...)}); err != nil {
		t.Fatal(err)
	}
	if state, err := restarted.Unseal(admin, &api.UnsealRequest{Share: append([]byte(nil), parts[2]...)}); err != nil || state.Sealed {
		t.Fatalf("recover replica: %v", err)
	}
	tokenLookup, err := restarted.OpenVaultSession(ctx, session.Token)
	if err != nil || tokenLookup.Project != project.Id || tokenLookup.Principal != Actor(workload).Principal ||
		string(tokenLookup.JWT) != fixtureJWT {
		t.Fatalf("operator token lookup: %v", err)
	}
	clear(tokenLookup.JWT)
	if err := second.RevokeVaultSession(ctx, session.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.OpenVaultSession(ctx, session.Token); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked operator token accepted: %v", err)
	}
	expiring, err := second.IssueVaultSession(workload, project.Id, []byte(fixtureJWT))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, "UPDATE vault_client_tokens SET expires_at = now() - interval '1 second' WHERE id = $1::text::uuid", expiring.Accessor); err != nil {
		t.Fatal(err)
	}
	if _, err = second.OpenVaultSession(ctx, expiring.Token); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expired operator token accepted: %v", err)
	}

	t.Run("persisted generation", func(t *testing.T) {
		if _, err := pool.Exec(ctx, "UPDATE secret_versions SET kek_id=gen_random_uuid() WHERE version=3"); err != nil {
			t.Fatal(err)
		}
		if _, err := read(second, workload, 0); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("foreign envelope generation accepted: %v", err)
		}
		if _, err := pool.Exec(ctx, "UPDATE secret_versions SET kek_id=$1::text::uuid WHERE version=3", initialized.SetupId); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "UPDATE system_state SET setup_id=gen_random_uuid() WHERE singleton"); err != nil {
			t.Fatal(err)
		}
		if second.ReadyForData(ctx) {
			t.Fatal("replica with stale master key reported ready")
		}
		if _, err := read(second, workload, 0); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("stale master key read: %v", err)
		}
		if _, err := second.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id, Name: "stale", Value: []byte("blocked")}); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("stale master key write: %v", err)
		}
		if _, err := second.IssueVaultSession(workload, project.Id, []byte(fixtureJWT)); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("stale master key issued Vault session: %v", err)
		}
		if err := second.Tick(ctx); err != nil || second.Ready() {
			t.Fatalf("stale key was not removed from memory: %v", err)
		}
		if _, err := pool.Exec(ctx, "UPDATE system_state SET setup_id=$1::text::uuid WHERE singleton", initialized.SetupId); err != nil {
			t.Fatal(err)
		}
	})
	if t.Failed() {
		return
	}

	t.Run("backup and restore", func(t *testing.T) {
		restoreDSN := os.Getenv("MANAGER_RESTORE_TEST_DSN")
		if restoreDSN == "" {
			t.Skip("set MANAGER_RESTORE_TEST_DSN to an empty TLS-enabled test database")
		}
		archive := filepath.Join(t.TempDir(), "manager.dump")
		for _, command := range []*exec.Cmd{
			exec.CommandContext(ctx, "pg_dump", "--dbname", dsn, "--format=custom", "--file", archive),
			exec.CommandContext(ctx, "pg_restore", "--dbname", restoreDSN, "--exit-on-error", "--no-owner", archive),
		} {
			if err := command.Run(); err != nil {
				t.Fatalf("%s failed: %v", filepath.Base(command.Path), err)
			}
		}
		restored, err := storage.Open(ctx, restoreDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer restored.Close()
		if err := storage.Migrate(ctx, restored); err != nil {
			t.Fatal(err)
		}
		instance := New(restored, seal.AES, nil, []string{"test-admin"}, "urn:smoke-test", io.Discard, prometheus.NewRegistry(), nil)
		defer instance.Close()
		if _, err := read(instance, workload, 0); status.Code(err) != codes.FailedPrecondition {
			t.Fatalf("restored archive accessible before unseal: %v", err)
		}
		for _, part := range parts[1:] {
			if _, err := instance.Unseal(admin, &api.UnsealRequest{Share: append([]byte(nil), part...)}); err != nil {
				t.Fatal(err)
			}
		}
		for _, revision := range []struct {
			version uint64
			value   string
		}{{1, "old-data"}, {2, "new-data"}, {3, "old-data"}} {
			value, err := read(instance, workload, revision.version)
			if err != nil || string(value.Value) != revision.value {
				t.Fatalf("read restored version %d: %v", revision.version, err)
			}
		}
	})

	t.Run("migrate Shamir to KMS and read existing versions", func(t *testing.T) {
		wrapper := testWrapper{key: seal.RandomKey()}
		defer clear(wrapper.key)
		newKMSReplica := func(kms seal.KMS) *Manager {
			return New(pool, seal.AES, kms, []string{"test-admin"}, "urn:migration-test", io.Discard, prometheus.NewRegistry(), nil)
		}
		transitionRequest := func() *api.EnableAutoUnsealRequest {
			return &api.EnableAutoUnsealRequest{Confirm: true, Shares: [][]byte{
				append([]byte(nil), parts[0]...), append([]byte(nil), parts[1]...),
			}}
		}
		withBrokenKMS := newKMSReplica(rejectUnwrap{wrapper})
		defer withBrokenKMS.Close()
		if _, err := withBrokenKMS.EnableAutoUnseal(admin, transitionRequest()); status.Code(err) != codes.Unavailable {
			t.Fatalf("migration accepted a wrapping without verifying recovery: %v", err)
		}
		before, err := withBrokenKMS.Status(ctx, &emptypb.Empty{})
		if err != nil || before.Mode != api.SealMode_SEAL_MODE_SHAMIR || before.Threshold != 2 {
			t.Fatalf("failed transition changed persisted Shamir state: %v / %v", before, err)
		}
		migrating := newKMSReplica(wrapper)
		defer migrating.Close()
		if _, err := migrating.EnableAutoUnseal(workload, transitionRequest()); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("non-admin switched the seal mode: %v", err)
		}
		invalid := transitionRequest()
		invalid.Shares[1][0] ^= 1
		if _, err := migrating.EnableAutoUnseal(admin, invalid); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid share switched the seal mode: %v", err)
		}
		result, err := migrating.EnableAutoUnseal(admin, transitionRequest())
		if err != nil || result.Mode != api.SealMode_SEAL_MODE_KMS_V2 || result.Sealed {
			t.Fatalf("could not migrate from sealed Shamir replica: %v / %v", result, err)
		}
		if _, err := migrating.EnableAutoUnseal(admin, &api.EnableAutoUnsealRequest{Confirm: true}); err != nil {
			t.Fatalf("retry after successful transition: %v", err)
		}
		migrating.Close()
		replacement := newKMSReplica(wrapper)
		defer replacement.Close()
		if err := replacement.Tick(ctx); err != nil || !replacement.ReadyForData(ctx) {
			t.Fatalf("replacement did not automatically recover: %v", err)
		}
		for version, expected := range map[uint64]string{1: "old-data", 2: "new-data", 3: "old-data"} {
			value, err := read(replacement, workload, version)
			if err != nil || string(value.Value) != expected {
				t.Fatalf("historical version %d did not survive migration: %v", version, err)
			}
		}
	})
}

type rejectUnwrap struct{ seal.KMS }

func (rejectUnwrap) Unwrap(context.Context, seal.Envelope) ([]byte, error) {
	return nil, fmt.Errorf("KMS unavailable")
}
