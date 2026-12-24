package provider

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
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
	"example.com/secret-manager/internal/manager"
	"example.com/secret-manager/internal/seal"
	"example.com/secret-manager/internal/storage"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const vsoNamespace = "concierge-vso-fixture"
const vsoAudience = "concierge-vso-test"
const vsoIdentity = "k8s:" + vsoNamespace + ":reader"

func startVSOServiceProvider(t *testing.T) (map[string]*externalEngine, *atomic.Int32, *atomic.Bool) {
	t.Helper()
	var renewals atomic.Int32
	var revoked atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			LeaseID  string    `json:"leaseId"`
			Service  string    `json:"service"`
			NotAfter time.Time `json:"notAfter"`
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer fixture-auth" ||
			json.NewDecoder(r.Body).Decode(&input) != nil || input.LeaseID == "" || input.Service != "example-api" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/issue":
			vaultJSON(w, http.StatusCreated, serviceLeaseReply{Credentials: map[string]string{"token": "service-fixture-token"}, ExpiresAt: input.NotAfter})
		case "/renew":
			renewals.Add(1)
			vaultJSON(w, http.StatusOK, serviceLeaseReply{ExpiresAt: input.NotAfter})
		case "/revoke":
			revoked.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	root := t.TempDir()
	ca, config := filepath.Join(root, "ca.crt"), filepath.Join(root, "services.json")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(fmt.Sprintf(`[{"name":"example-api","endpoint":%q,"token":"fixture-auth","renewable":true}]`, server.URL)), 0600); err != nil {
		t.Fatal(err)
	}
	services, err := LoadServiceEngines(config, ca)
	if err != nil {
		t.Fatal(err)
	}
	return services, &renewals, &revoked
}

func vsoKubectl(ctx context.Context, data []byte, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, "kubectl", args...)
	command.Stdin = bytes.NewReader(data)
	return command.Output()
}

func vsoTokenReview(ctx context.Context, jwt string) (manager.Identity, error) {
	request, err := json.Marshal(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
		"spec": map[string]any{"token": jwt, "audiences": []string{vsoAudience}}})
	if err != nil {
		return manager.Identity{}, status.Error(codes.Internal, "encode test TokenReview")
	}
	defer clear(request)
	response, err := vsoKubectl(ctx, request, "create", "-f", "-", "-o", "json")
	var review struct {
		Status struct {
			Authenticated bool
			Audiences     []string
			User          struct{ Username string }
		}
	}
	if err != nil || json.Unmarshal(response, &review) != nil || !review.Status.Authenticated ||
		len(review.Status.Audiences) != 1 || review.Status.Audiences[0] != vsoAudience ||
		review.Status.User.Username != "system:serviceaccount:"+vsoNamespace+":reader" {
		return manager.Identity{}, status.Error(codes.Unauthenticated, "test TokenReview failed")
	}
	return manager.Identity{Namespace: vsoNamespace, Principal: vsoIdentity}, nil
}

func startVSOServer(t *testing.T, gateway string, handler http.Handler) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Concierge VSO test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP(gateway)},
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(gateway, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler},
		TLS: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func vsoEventually(t *testing.T, ctx context.Context, description string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("VSO did not %s", description)
}

func TestVSOWithLiveOperator(t *testing.T) {
	gateway, mainDSN, leaseDSN := os.Getenv("VSO_TEST_IP"), os.Getenv("VSO_TEST_DSN"), os.Getenv("VSO_LEASE_TEST_DSN")
	if gateway == "" || mainDSN == "" || leaseDSN == "" {
		t.Skip("requires an isolated Kubernetes cluster with VSO and two PostgreSQL test databases")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	pool, err := storage.Open(ctx, mainDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := storage.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	leasePool, err := OpenLeaseDatabase(ctx, leaseDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer leasePool.Close()
	m := manager.New(pool, seal.AES, nil, []string{"test-admin"}, "urn:vso-fixture", io.Discard, prometheus.NewRegistry(), nil)
	defer m.Close()
	admin := manager.WithIdentity(ctx, manager.Identity{Principal: "oidc:test-admin"})
	init, err := m.Initialize(admin, &api.InitializeRequest{Mode: api.SealMode_SEAL_MODE_SHAMIR, Shares: 2, Threshold: 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ConfirmInitialize(admin, &api.ConfirmInitializeRequest{SetupId: init.SetupId, Shares: init.Shares}); err != nil {
		t.Fatal(err)
	}
	project, err := m.CreateProject(admin, &api.CreateProjectRequest{Project: &api.Project{Name: "vso-fixture", Environment: "test", Namespace: vsoNamespace}})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"kv/operator-fixture", manager.DatabasePath, "credentials/example-api"} {
		if err := m.ChangePathGrant(admin, project.Id, manager.PathGrant{Path: path, Principal: vsoIdentity, Role: "ROLE_READER"}, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id, Name: "operator-fixture", Value: []byte(`{"proof":"static-fixture"}`)}); err != nil {
		t.Fatal(err)
	}
	services, genericRenewals, genericRevoked := startVSOServiceProvider(t)
	engines := Engines{Database: leasePool, Services: services}
	mux := http.NewServeMux()
	Vault(mux, m, vsoTokenReview, engines)
	address, ca := startVSOServer(t, gateway, mux)
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata: {name: %[1]s}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: reader, namespace: %[1]s}
---
apiVersion: v1
kind: Secret
metadata: {name: fixture-ca, namespace: %[1]s}
data: {ca.crt: %[2]s}
---
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultConnection
metadata: {name: fixture, namespace: %[1]s}
spec: {address: %[3]s, caCertSecretRef: fixture-ca}
---
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultAuth
metadata: {name: fixture, namespace: %[1]s}
spec:
  vaultConnectionRef: fixture
  method: kubernetes
  mount: kubernetes
  kubernetes: {role: %[4]s, serviceAccount: reader, audiences: [%[5]s]}
---
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultStaticSecret
metadata: {name: fixture-static, namespace: %[1]s}
spec:
  vaultAuthRef: fixture
  mount: kv
  type: kv-v2
  path: %[4]s/operator-fixture
  refreshAfter: 6s
  destination: {name: fixture-static, create: true}
---
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultDynamicSecret
metadata: {name: fixture-dynamic, namespace: %[1]s}
spec:
  vaultAuthRef: fixture
  mount: database
  path: creds/readonly
  renewalPercent: 10
  revoke: true
  destination: {name: fixture-dynamic, create: true}
---
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultDynamicSecret
metadata: {name: fixture-api, namespace: %[1]s}
spec:
  vaultAuthRef: fixture
  mount: dynamic
  path: creds/example-api
  renewalPercent: 10
  revoke: true
  destination: {name: fixture-api, create: true}
`, vsoNamespace, base64.StdEncoding.EncodeToString(ca), address, project.Id, vsoAudience)
	if _, err := vsoKubectl(ctx, []byte(manifest), "apply", "-f", "-"); err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			t.Log(string(failure.Stderr))
		}
		t.Fatalf("apply fixture manifests: %v", err)
	}
	read := func(name string) map[string][]byte {
		data, err := vsoKubectl(ctx, nil, "-n", vsoNamespace, "get", "secret", name, "-o", "json")
		var result struct{ Data map[string][]byte }
		if err != nil || json.Unmarshal(data, &result) != nil {
			return nil
		}
		return result.Data
	}
	vsoEventually(t, ctx, "copy the initial KV data", func() bool { return string(read("fixture-static")["proof"]) == "static-fixture" })
	if _, err := m.WriteSecret(admin, &api.WriteSecretRequest{ProjectId: project.Id, Name: "operator-fixture", Value: []byte(`{"proof":"updated-fixture"}`)}); err != nil {
		t.Fatal(err)
	}
	vsoEventually(t, ctx, "copy the rotated KV value", func() bool { return string(read("fixture-static")["proof"]) == "updated-fixture" })
	var username, password string
	vsoEventually(t, ctx, "write the database credential", func() bool {
		data := read("fixture-dynamic")
		username, password = string(data["username"]), string(data["password"])
		return strings.HasPrefix(username, "cnsl_") && len(password) == 43
	})
	db, err := pgx.ParseConfig(leaseDSN)
	if err != nil {
		t.Fatal(err)
	}
	db.User, db.Password = username, password
	conn, err := pgx.ConnectConfig(ctx, db)
	if err != nil {
		t.Fatal("VSO credential cannot log in to PostgreSQL")
	}
	defer conn.Close(context.Background())
	var initial time.Time
	if err := leasePool.QueryRow(ctx, "SELECT expires_at FROM concierge_leases.leases WHERE login=$1", username).Scan(&initial); err != nil {
		t.Fatal(err)
	}
	vsoEventually(t, ctx, "renew the same database lease", func() bool {
		var next time.Time
		return leasePool.QueryRow(ctx, "SELECT expires_at FROM concierge_leases.leases WHERE login=$1", username).Scan(&next) == nil && next.After(initial)
	})
	if _, err := vsoKubectl(ctx, nil, "-n", vsoNamespace, "delete", "vaultdynamicsecret", "fixture-dynamic", "--wait=false"); err != nil {
		t.Fatal(err)
	}
	vsoEventually(t, ctx, "revoke the database lease", func() bool {
		var allowed bool
		return leasePool.QueryRow(ctx, "SELECT rolcanlogin FROM pg_roles WHERE rolname=$1", username).Scan(&allowed) == nil && !allowed
	})
	vsoEventually(t, ctx, "sync a token from the generic credential service", func() bool {
		return string(read("fixture-api")["token"]) == "service-fixture-token"
	})
	vsoEventually(t, ctx, "renew the generic service lease", func() bool { return genericRenewals.Load() > 0 })
	if _, err := vsoKubectl(ctx, nil, "-n", vsoNamespace, "delete", "vaultdynamicsecret", "fixture-api", "--wait=false"); err != nil {
		t.Fatal(err)
	}
	vsoEventually(t, ctx, "revoke the generic service lease", genericRevoked.Load)
}
