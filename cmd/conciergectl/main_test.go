package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISecretReadWriteAndRedirect(t *testing.T) {
	secret := []byte{0, 'a', 255}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cli-test-token" {
			t.Error("bearer token missing")
		}
		switch {
		case r.URL.Path == "/v1/projects/fixture/secrets/example/value" && r.Method == http.MethodPut:
			var body struct {
				Value           []byte `json:"value"`
				ExpectedVersion string `json:"expectedVersion"`
				TTLSeconds      int    `json:"ttlSeconds"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || !bytes.Equal(body.Value, secret) || body.ExpectedVersion != "7" || body.TTLSeconds != 120 {
				t.Error("invalid secret write body")
			}
			_, _ = w.Write([]byte(`{"number":"8"}`))
		case r.URL.Path == "/v1/projects/fixture/secrets/example/value" && r.URL.Query().Get("version") == "8":
			_ = json.NewEncoder(w).Encode(map[string][]byte{"value": secret})
		case r.URL.Path == "/v1/projects":
			http.Redirect(w, r, "/should-not-follow", http.StatusFound)
		default:
			t.Errorf("unexpected API request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("cli-test-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONCIERGE_ORIGIN", server.URL)
	t.Setenv("CONCIERGE_CA", ca)
	t.Setenv("CONCIERGE_TOKEN_FILE", token)
	var output bytes.Buffer
	if err := runContext(context.Background(), []string{"put", "--ttl", "2m", "--if-version", "7", "fixture", "example"}, bytes.NewReader(secret), &output); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := runContext(context.Background(), []string{"get", "fixture", "example", "8"}, strings.NewReader(""), &output); err != nil || !bytes.Equal(output.Bytes(), secret) {
		t.Fatalf("invalid secret output: %v", err)
	}
	output.Reset()
	if err := runContext(context.Background(), []string{"projects"}, strings.NewReader(""), &output); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("client followed redirect: %v", err)
	}
}
