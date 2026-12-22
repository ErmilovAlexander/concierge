package manager

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
}
