package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/manager"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	vaultTestProject = "8bdf7f12-c9b4-4eb6-84bf-72ee472fcb2f"
	vaultTestJWT     = "verified-service-account-token"
	vaultTestClient  = "issued-client-token"
	vaultTestUser    = "k8s:team:concierge-vso"
)

type vaultFixture struct {
	sealed   bool
	revoked  bool
	expired  bool
	version  uint64
	value    string
	lastRead *api.ReadSecretRequest
}

func (v *vaultFixture) Status(context.Context, *emptypb.Empty) (*api.SystemStatus, error) {
	return &api.SystemStatus{Initialized: true, Sealed: v.sealed, Threshold: 3}, nil
}

func (v *vaultFixture) IssueVaultSession(ctx context.Context, project string, jwt []byte) (manager.VaultSession, error) {
	if manager.Actor(ctx).Principal != vaultTestUser || project != vaultTestProject || string(jwt) != vaultTestJWT {
		return manager.VaultSession{}, status.Error(codes.PermissionDenied, "incorrect login identity or scope")
	}
	return manager.VaultSession{Token: vaultTestClient, Accessor: "client-accessor", ExpiresAt: time.Now().Add(manager.VaultTokenTTL)}, nil
}

func (v *vaultFixture) OpenVaultSession(_ context.Context, token string) (manager.VaultSession, error) {
	if v.sealed {
		return manager.VaultSession{}, status.Error(codes.FailedPrecondition, "replica is sealed")
	}
	if token != vaultTestClient || v.expired || v.revoked {
		return manager.VaultSession{}, status.Error(codes.Unauthenticated, "invalid client token")
	}
	return manager.VaultSession{Project: vaultTestProject, Principal: vaultTestUser, JWT: []byte(vaultTestJWT),
		Accessor: "client-accessor", ExpiresAt: time.Now().Add(manager.VaultTokenTTL)}, nil
}

func (v *vaultFixture) RevokeVaultSession(_ context.Context, token string) error {
	if token != vaultTestClient {
		return status.Error(codes.Unauthenticated, "invalid client token")
	}
	v.revoked = true
	return nil
}

func (v *vaultFixture) ReadSecret(ctx context.Context, req *api.ReadSecretRequest) (*api.SecretValue, error) {
	v.lastRead = req
	if manager.Actor(ctx).Principal != vaultTestUser {
		return nil, status.Error(codes.PermissionDenied, "incorrect read identity")
	}
	return &api.SecretValue{Value: []byte(v.value), Version: &api.Version{
		Number: v.version, CreatedAt: timestamppb.New(time.Unix(1, 0).UTC()),
	}}, nil
}

func TestVaultStaticSecretPeriodicSync(t *testing.T) {
	backend := &vaultFixture{version: 1, value: `{"password":"fixture-one","id":9007199254740993}`}
	tokenValid := true
	mux := http.NewServeMux()
	vaultRoutes(mux, backend, func(_ context.Context, jwt string) (manager.Identity, error) {
		if !tokenValid || jwt != vaultTestJWT {
			return manager.Identity{}, status.Error(codes.Unauthenticated, "invalid service account")
		}
		return manager.Identity{Principal: vaultTestUser, Namespace: "team"}, nil
	}, nil)
	request := func(method, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Vault-Token", vaultTestClient)
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, req)
		if recorder.Code != want || recorder.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: got status %d and cache control %q, want %d and no-store", method, path,
				recorder.Code, recorder.Header().Get("Cache-Control"), want)
		}
		return recorder.Body.String()
	}

	// VaultConnection uses seal-status, and the Vault SDK uses PUT to log in and revoke.
	request(http.MethodGet, "/v1/sys/seal-status", "", http.StatusOK)
	login := request(http.MethodPut, "/v1/auth/kubernetes/login",
		`{"role":"`+vaultTestProject+`","jwt":"`+vaultTestJWT+`"}`, http.StatusOK)
	var auth struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			Accessor      string `json:"accessor"`
			Renewable     bool   `json:"renewable"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal([]byte(login), &auth); err != nil || auth.Auth.ClientToken != vaultTestClient ||
		auth.Auth.Accessor == "" || auth.Auth.Renewable || auth.Auth.LeaseDuration <= 0 {
		t.Fatalf("invalid Vault auth response: %v", err)
	}
	request(http.MethodGet, "/v1/auth/token/lookup-self", "", http.StatusOK)
	path := "/v1/kv/data/" + vaultTestProject + "/database-password"
	if body := request(http.MethodGet, path, "", http.StatusOK); !strings.Contains(body, `"version":1`) ||
		!strings.Contains(body, `"password":"fixture-one"`) || !strings.Contains(body, `"id":9007199254740993`) {
		t.Fatal("KV v2 response lacks the original version or data")
	}
	backend.version, backend.value = 2, "fixture-two"
	if body := request(http.MethodGet, path+"?version=2", "", http.StatusOK); !strings.Contains(body, `"version":2`) ||
		!strings.Contains(body, `"value":"fixture-two"`) || backend.lastRead.GetVersion() != 2 {
		t.Fatal("KV v2 response lacks the new version or text value")
	}

	backend.lastRead = nil
	request(http.MethodGet, "/v1/kv/data/another-project/database-password", "", http.StatusForbidden)
	tokenValid = false
	request(http.MethodGet, path, "", http.StatusForbidden)
	tokenValid = true
	backend.expired = true
	request(http.MethodGet, path, "", http.StatusForbidden)
	backend.expired = false
	backend.sealed = true
	request(http.MethodGet, "/v1/sys/seal-status", "", http.StatusOK)
	request(http.MethodGet, "/v1/sys/health", "", http.StatusServiceUnavailable)
	request(http.MethodGet, path, "", http.StatusServiceUnavailable)
	backend.sealed = false
	request(http.MethodPut, "/v1/auth/token/revoke-self", "", http.StatusNoContent)
	request(http.MethodGet, path, "", http.StatusForbidden)
	if backend.lastRead != nil {
		t.Fatal("a denied request reached the secret backend")
	}
}
