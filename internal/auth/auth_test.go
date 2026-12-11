package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestTokenReviewRequiresExactAudienceAndServiceAccount(t *testing.T) {
	for _, test := range []struct {
		name, audience, user string
		want                 codes.Code
	}{
		{"valid", "secret-manager", "system:serviceaccount:apps:worker", codes.OK},
		{"wrong audience", "default", "system:serviceaccount:apps:worker", codes.Unauthenticated},
		{"human", "secret-manager", "developer", codes.Unauthenticated},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req reviewRequest
				if r.Header.Get("Authorization") != "Bearer reviewer-token" ||
					json.NewDecoder(r.Body).Decode(&req) != nil || len(req.Spec.Audiences) != 1 ||
					req.Spec.Audiences[0] != "secret-manager" || req.Spec.Token != "workload-token" {
					t.Error("invalid outgoing TokenReview")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				var response reviewResponse
				response.Status.Authenticated = true
				response.Status.Audiences = []string{test.audience}
				response.Status.User.Username = test.user
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			token := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(token, []byte("reviewer-token"), 0600); err != nil {
				t.Fatal(err)
			}
			reviewer := &Kubernetes{client: server.Client(), endpoint: server.URL, token: token, Audience: "secret-manager"}
			identity, err := reviewer.identity(context.Background(), "workload-token")
			if status.Code(err) != test.want {
				t.Fatalf("got %v, want %v", err, test.want)
			}
			if err == nil && (identity.Principal != "k8s:apps:worker" || identity.Namespace != "apps") {
				t.Fatalf("unexpected identity: %+v", identity)
			}
		})
	}
}
