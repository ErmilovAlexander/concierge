package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

func TestAnsibleLDAPRevokesLeaseOnFailure(t *testing.T) {
	projectID, leaseID := uuid.New(), uuid.New()
	base := "/v1/projects/" + projectID.String() + "/ldap/leases"
	var revoked atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == base && r.Method == http.MethodPost:
			fmt.Fprintf(w, `{"id":%q,"username":"cns-test","password":"{{ literal }}","expiresAt":%q}`,
				leaseID.String(), time.Now().Add(time.Minute).Format(time.RFC3339))
		case r.URL.Path == base+"/"+leaseID.String() && r.Method == http.MethodDelete:
			revoked.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("CONCIERGE_RUNTIME_DIR", dir)
	o, err := parseAnsible([]string{"--mode", "ldap", "--domain", "corp.example.org", projectID.String(), "--", "test.yml"})
	if err != nil {
		t.Fatal(err)
	}
	client := &apiClient{http: server.Client(), origin: server.URL}
	failed := errors.New("playbook failed")
	err = withAnsibleCredentials(context.Background(), client, o, func(ctx context.Context, vars string) error {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) >= time.Minute {
			t.Error("playbook was not bounded by the lease lifetime")
		}
		raw, err := os.ReadFile(vars)
		if err != nil || !bytes.Contains(raw, []byte(`ansible_password: !unsafe "{{ literal }}"`)) ||
			!bytes.Contains(raw, []byte(`ansible_user: !unsafe "cns-test@corp.example.org"`)) {
			t.Error("password or username was not provided as an Ansible literal")
		}
		return failed
	})
	if !errors.Is(err, failed) || !revoked.Load() {
		t.Fatalf("playbook failure or lease revoke lost: %v / %v", err, revoked.Load())
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatalf("temporary files were not cleaned up: %v / %v", files, err)
	}
}

func TestAnsibleUsesEphemeralSSHIdentity(t *testing.T) {
	_, ca, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(ca)
	if err != nil {
		t.Fatal(err)
	}
	projectID := uuid.New().String()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/projects/"+projectID+"/ssh/sign" {
			t.Error("invalid certificate signing route")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var request struct {
			PublicKey  string
			TTLSeconds int
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.TTLSeconds != 120 {
			t.Error("invalid certificate signing request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(request.PublicKey))
		if err != nil {
			t.Error("private or invalid key sent to signing endpoint")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now()
		cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"ansible"},
			ValidAfter: uint64(now.Add(-time.Second).Unix()), ValidBefore: uint64(now.Add(2 * time.Minute).Unix())}
		if err := cert.SignCert(rand.Reader, signer); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"certificate": string(ssh.MarshalAuthorizedKey(cert))})
	}))
	defer server.Close()
	dir := t.TempDir()
	t.Setenv("CONCIERGE_RUNTIME_DIR", dir)
	o, err := parseAnsible([]string{"--mode", "ssh-cert", "--ttl", "2m", "--user", "ansible", projectID, "--", "test.yml"})
	if err != nil {
		t.Fatal(err)
	}
	client := &apiClient{http: server.Client(), origin: server.URL}
	err = withAnsibleCredentials(context.Background(), client, o, func(_ context.Context, vars string) error {
		raw, err := os.ReadFile(vars)
		if err != nil || !strings.Contains(string(raw), "ansible_ssh_private_key_file: !unsafe ") {
			return errors.New("missing OpenSSH identity file option")
		}
		path := filepath.Join(filepath.Dir(vars), "identity")
		private, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		key, err := ssh.ParsePrivateKey(private)
		if err != nil {
			return err
		}
		certRaw, err := os.ReadFile(path + "-cert.pub")
		if err != nil {
			return err
		}
		parsed, _, _, _, err := ssh.ParseAuthorizedKey(certRaw)
		cert, ok := parsed.(*ssh.Certificate)
		if err != nil || !ok || !bytes.Equal(key.PublicKey().Marshal(), cert.Key.Marshal()) {
			return errors.New("certificate does not match the locally generated private key")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
