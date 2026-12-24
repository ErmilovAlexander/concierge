package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"example.com/secret-manager/internal/manager"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestVaultDynamicSecretLease(t *testing.T) {
	const id = "b051588b-7429-485b-9a52-286e503d9f73"
	var actions []string
	mux := http.NewServeMux()
	vaultRoutes(mux, &vaultFixture{}, func(_ context.Context, jwt string) (manager.Identity, error) {
		if jwt != vaultTestJWT {
			return manager.Identity{}, status.Error(codes.Unauthenticated, "invalid token")
		}
		return manager.Identity{Principal: vaultTestUser, Namespace: "team"}, nil
	}, func(ctx context.Context, project, action, lease string, ttl int) (leaseResponse, error) {
		if project != vaultTestProject || manager.Actor(ctx).Principal != vaultTestUser || ttl != vaultDatabaseTTL ||
			(action == "issue" && lease != "") || (action != "issue" && lease != id) {
			t.Fatal("request lost project, identity, lease or increment")
		}
		actions = append(actions, action)
		return leaseResponse{ID: id, Username: "fixture", Password: "fixture-password", ExpiresAt: time.Now().Add(120 * time.Second)}, nil
	})
	call := func(method, path, token, body string, want int) vaultLeaseReply {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Vault-Token", token)
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, req)
		if recorder.Code != want {
			t.Fatalf("%s %s: got HTTP %d, want %d", method, path, recorder.Code, want)
		}
		var result vaultLeaseReply
		if want == http.StatusOK && json.Unmarshal(recorder.Body.Bytes(), &result) != nil {
			t.Fatal("invalid lease response")
		}
		return result
	}
	lease := call("GET", "/v1/database/creds/readonly", vaultTestClient, "", 200)
	if !lease.Renewable || lease.LeaseID != vaultDatabasePrefix+id || lease.LeaseDuration != 120 || lease.Data["username"] != "fixture" || lease.RequestID == "" {
		t.Fatal("missing Vault lease fields")
	}
	renew := `{"lease_id":"` + lease.LeaseID + `","increment":120}`
	if result := call("PUT", "/v1/sys/leases/renew", vaultTestClient, renew, 200); result.LeaseID != lease.LeaseID || len(result.Data) != 0 {
		t.Fatal("renewal changed the lease ID or returned credentials")
	}
	call("PUT", "/v1/sys/leases/revoke", vaultTestClient, `{"lease_id":"`+lease.LeaseID+`"}`, 204)
	call("PUT", "/v1/sys/leases/renew", vaultTestClient, `{"lease_id":"another/mount/`+id+`"}`, 400)
	call("GET", "/v1/database/creds/readonly", "invalid", "", 403)
	if strings.Join(actions, ",") != "issue,renew,revoke" {
		t.Fatal("an invalid request reached the lease backend")
	}
}
