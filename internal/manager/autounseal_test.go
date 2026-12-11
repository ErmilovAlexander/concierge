package manager

import (
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/types/known/emptypb"
)

type testWrapper struct{ key []byte }

func (w testWrapper) Wrap(_ context.Context, key []byte) (seal.Envelope, error) {
	ciphertext, wrapped, err := seal.AES.Encrypt(w.key, key, uuid.Nil, uuid.Nil, 1)
	return seal.Envelope{Ciphertext: ciphertext, KeyID: "test-key", Annotations: map[string][]byte{"wrap.test": wrapped}}, err
}

func (w testWrapper) Unwrap(_ context.Context, data seal.Envelope) ([]byte, error) {
	if data.KeyID != "test-key" {
		return nil, fmt.Errorf("unknown key")
	}
	return seal.AES.Decrypt(w.key, data.Ciphertext, data.Annotations["wrap.test"], uuid.Nil, uuid.Nil, 1)
}

func TestPostgresAutoUnseal(t *testing.T) {
	dsn := os.Getenv("MANAGER_KMS_TEST_DSN")
	if dsn == "" {
		t.Skip("set MANAGER_KMS_TEST_DSN to an empty TLS-enabled test database")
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

	wrapper := testWrapper{key: seal.RandomKey()}
	defer clear(wrapper.key)
	first := New(pool, seal.AES, wrapper, []string{"test-admin"}, "urn:kms-test", io.Discard, prometheus.NewRegistry(), nil)
	defer first.Close()
	admin := WithIdentity(ctx, Identity{Principal: "oidc:test-admin"})
	reply, err := first.Initialize(admin, &api.InitializeRequest{Mode: api.SealMode_SEAL_MODE_KMS_V2})
	if err != nil || !reply.System.Initialized || reply.System.Sealed || len(reply.Shares) != 0 {
		t.Fatalf("KMS initialization failed: %v", err)
	}
	project, err := first.CreateProject(admin, &api.CreateProjectRequest{
		Project: &api.Project{Name: "test-kms", Environment: "dev", Namespace: "team"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id,
		Name: "test-secret", Value: []byte("before-restart")}); err != nil {
		t.Fatal(err)
	}
	first.Close()
	second := New(pool, seal.AES, wrapper, []string{"test-admin"}, "urn:kms-test", io.Discard, prometheus.NewRegistry(), nil)
	defer second.Close()
	status, err := second.Status(admin, &emptypb.Empty{})
	if err != nil || !status.Sealed {
		t.Fatalf("new replica should begin sealed: %v", err)
	}
	if err := second.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	value, err := second.ReadSecret(admin, &api.ReadSecretRequest{ProjectId: project.Id, Name: "test-secret"})
	if err != nil || string(value.Value) != "before-restart" {
		t.Fatalf("read after automatic recovery: %v", err)
	}
}
