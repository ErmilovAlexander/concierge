package manager

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	kms "k8s.io/kms/apis/v2"
)

// Each fixture exposes the Kubernetes KMS v2 protocol on a Unix socket.
// Cloud key identifiers are representative. No cloud API or IAM is involved.
type cloudKMSFixture struct {
	kms.UnimplementedKeyManagementServiceServer
	firstID, secondID, annotation string
	initial, next                 testWrapper
	newPrimary, unavailable       atomic.Bool
}

func (k *cloudKMSFixture) Status(context.Context, *kms.StatusRequest) (*kms.StatusResponse, error) {
	if k.unavailable.Load() {
		return nil, status.Error(codes.Unavailable, "synthetic KMS unavailable")
	}
	id := k.firstID
	if k.newPrimary.Load() {
		id = k.secondID
	}
	return &kms.StatusResponse{Version: "v2", Healthz: "ok", KeyId: id}, nil
}

func (k *cloudKMSFixture) Encrypt(ctx context.Context, req *kms.EncryptRequest) (*kms.EncryptResponse, error) {
	if k.unavailable.Load() {
		return nil, status.Error(codes.Unavailable, "synthetic KMS unavailable")
	}
	if req.Uid == "" || len(req.Plaintext) != seal.KeySize {
		return nil, status.Error(codes.InvalidArgument, "invalid wrap request")
	}
	wrapper, id := k.initial, k.firstID
	if k.newPrimary.Load() {
		wrapper, id = k.next, k.secondID
	}
	envelope, err := wrapper.Wrap(ctx, req.Plaintext)
	if err != nil {
		return nil, err
	}
	return &kms.EncryptResponse{Ciphertext: envelope.Ciphertext, KeyId: id,
		Annotations: map[string][]byte{k.annotation: envelope.Annotations["wrap.test"]}}, nil
}

func (k *cloudKMSFixture) Decrypt(ctx context.Context, req *kms.DecryptRequest) (*kms.DecryptResponse, error) {
	if k.unavailable.Load() {
		return nil, status.Error(codes.Unavailable, "synthetic KMS unavailable")
	}
	if req.Uid == "" || len(req.Annotations[k.annotation]) == 0 {
		return nil, status.Error(codes.InvalidArgument, "missing wrapping metadata")
	}
	var wrapper testWrapper
	switch req.KeyId {
	case k.firstID:
		wrapper = k.initial
	case k.secondID:
		wrapper = k.next
	default:
		return nil, status.Error(codes.NotFound, "unknown KMS key generation")
	}
	plaintext, err := wrapper.Unwrap(ctx, seal.Envelope{Ciphertext: req.Ciphertext, KeyID: "test-key",
		Annotations: map[string][]byte{"wrap.test": req.Annotations[k.annotation]}})
	if err != nil {
		return nil, err
	}
	return &kms.DecryptResponse{Plaintext: plaintext}, nil
}

func TestPostgresAutoUnsealCloudKMSV2Fixtures(t *testing.T) {
	dsn := os.Getenv("MANAGER_KMS_TEST_DSN")
	if dsn == "" {
		t.Skip("set MANAGER_KMS_TEST_DSN to an empty TLS-enabled test database")
	}
	base, err := url.Parse(dsn)
	if err != nil || (base.Scheme != "postgresql" && base.Scheme != "postgres") {
		t.Fatal("MANAGER_KMS_TEST_DSN must be a PostgreSQL URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminPool, err := storage.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	for _, profile := range []struct{ name, firstID, secondID, annotation string }{
		{
			"AWS_KMS",
			"arn:aws:kms:eu-central-1:111122223333:key/aaaaaaaa-0000-4000-8000-000000000001",
			"arn:aws:kms:eu-central-1:111122223333:key/aaaaaaaa-0000-4000-8000-000000000002",
			"wrap.aws.example",
		},
		{
			"Azure_Key_Vault",
			"https://concierge-fixture.vault.azure.net/keys/unseal/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1",
			"https://concierge-fixture.vault.azure.net/keys/unseal/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2",
			"wrap.azure.example",
		},
		{
			"Google_Cloud_KMS",
			"projects/concierge-fixture/locations/europe-west1/keyRings/test/cryptoKeys/unseal/cryptoKeyVersions/1",
			"projects/concierge-fixture/locations/europe-west1/keyRings/test/cryptoKeys/unseal/cryptoKeyVersions/2",
			"wrap.gcp.example",
		},
	} {
		t.Run(profile.name, func(t *testing.T) {
			schema := "test_kms_" + uuid.NewString()[:8]
			quoted := pgx.Identifier{schema}.Sanitize()
			if _, err := adminPool.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				if _, err := adminPool.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
					t.Errorf("remove test schema: %v", err)
				}
			})
			scoped := *base
			options := scoped.Query()
			options.Set("search_path", schema)
			scoped.RawQuery = options.Encode()
			pool, err := storage.Open(ctx, scoped.String())
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			if err := storage.Migrate(ctx, pool); err != nil {
				t.Fatal(err)
			}

			fixture := &cloudKMSFixture{firstID: profile.firstID, secondID: profile.secondID, annotation: profile.annotation,
				initial: testWrapper{key: seal.RandomKey()}, next: testWrapper{key: seal.RandomKey()}}
			socket := filepath.Join(t.TempDir(), "kms.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			server := grpc.NewServer()
			kms.RegisterKeyManagementServiceServer(server, fixture)
			go func() { _ = server.Serve(listener) }()
			defer func() {
				server.GracefulStop()
				clear(fixture.initial.key)
				clear(fixture.next.key)
			}()
			admin := WithIdentity(ctx, Identity{Principal: "oidc:test-admin"})
			firstClient, err := seal.ConnectKMS(socket)
			if err != nil {
				t.Fatal(err)
			}
			defer firstClient.Close()
			first := New(pool, seal.AES, firstClient, []string{"test-admin"}, "urn:cloud-kms-test", io.Discard, prometheus.NewRegistry(), nil)
			defer first.Close()
			init, err := first.Initialize(admin, &api.InitializeRequest{Mode: api.SealMode_SEAL_MODE_KMS_V2})
			if err != nil || init.System.Sealed || len(init.Shares) != 0 {
				t.Fatalf("KMS v2 init: %v", err)
			}
			project, err := first.CreateProject(admin, &api.CreateProjectRequest{
				Project: &api.Project{Name: "kms-fixture", Environment: "test", Namespace: "test"},
			})
			if err != nil {
				t.Fatal(err)
			}
			const fixtureValue = "stored-before-restart"
			if _, err := first.WriteSecret(admin, &api.WriteSecretRequest{
				ProjectId: project.Id, Name: "secret", Value: []byte(fixtureValue),
			}); err != nil {
				t.Fatal(err)
			}
			state, err := getState(ctx, pool, stateUnlocked)
			if err != nil || state.envelope.KeyID != profile.firstID || len(state.envelope.Annotations[profile.annotation]) == 0 ||
				bytes.Equal(first.key, state.envelope.Ciphertext) {
				t.Fatalf("persisted wrapping does not preserve key ID, annotations or ciphertext: %v", err)
			}
			first.Close()
			_ = firstClient.Close()

			fixture.newPrimary.Store(true)
			fixture.unavailable.Store(true)
			replacementClient, err := seal.ConnectKMS(socket)
			if err != nil {
				t.Fatal(err)
			}
			defer replacementClient.Close()
			replacement := New(pool, seal.AES, replacementClient, []string{"test-admin"}, "urn:cloud-kms-test", io.Discard, prometheus.NewRegistry(), nil)
			defer replacement.Close()
			if result, err := replacement.Status(admin, &emptypb.Empty{}); err != nil || !result.Sealed {
				t.Fatalf("replacement must start sealed: %v", err)
			}
			ref := &api.ReadSecretRequest{ProjectId: project.Id, Name: "secret"}
			if err := replacement.Tick(ctx); status.Code(err) != codes.Unavailable {
				t.Fatalf("provider outage returned %v", err)
			}
			if _, err := replacement.ReadSecret(admin, ref); status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("outage allowed secret access: %v", err)
			}
			fixture.unavailable.Store(false)
			probe := seal.RandomKey()
			currentWrapping, err := replacementClient.Wrap(ctx, probe)
			clear(probe)
			if err != nil || currentWrapping.KeyID != profile.secondID {
				t.Fatalf("new primary key was not used for a fresh wrap: %v", err)
			}
			if err := replacement.Tick(ctx); err != nil || !replacement.ReadyForData(ctx) {
				t.Fatalf("automatic recovery using former key generation: %v", err)
			}
			result, err := replacement.ReadSecret(admin, ref)
			if err != nil || string(result.Value) != fixtureValue {
				t.Fatalf("could not read the value after recovery: %v", err)
			}
		})
	}
}
