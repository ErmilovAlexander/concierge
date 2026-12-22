package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestConciergeVersionContract(t *testing.T) {
	expect := credential{User: roleA, Password: "sample"}
	plain, err := json.Marshal(expect)
	if err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("fixture-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"value": plain, "version": map[string]string{"number": "7"}})
		case http.MethodPut:
			var body struct {
				Value    []byte
				Expected uint64 `json:"expectedVersion,string"`
			}
			var candidate credential
			if json.NewDecoder(r.Body).Decode(&body) != nil || body.Expected != 7 ||
				json.Unmarshal(body.Value, &candidate) != nil || candidate.User != roleB {
				w.WriteHeader(http.StatusConflict)
				return
			}
			_, _ = w.Write([]byte(`{"number":"8"}`))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer api.Close()
	s := secretStore{url: api.URL, tokenFile: token, client: api.Client()}
	current, version, err := s.latest(context.Background())
	if err != nil || version != 7 || current != expect {
		t.Fatalf("read fixture version: %d, %v", version, err)
	}
	if newVersion, err := s.publish(context.Background(), credential{User: otherRole(current.User), Password: "replacement"}, version); err != nil || newVersion != 8 {
		t.Fatalf("publish fixture version: %d, %v", newVersion, err)
	}
	if _, err := s.publish(context.Background(), current, 6); err == nil {
		t.Fatal("stale expected version accepted")
	}
}

func TestRotationRejectsFixedSecret(t *testing.T) {
	err := rotate(context.Background(), secretStore{name: "fixed-postgres-credentials"}, "stage", 0)
	if err == nil || err.Error() != "rotation requires the configured rotation secret" {
		t.Fatalf("unexpected handling of fixed credentials: %v", err)
	}
}
