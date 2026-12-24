package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"example.com/secret-manager/internal/manager"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type externalCredential struct {
	ID        string            `json:"id"`
	Username  string            `json:"username,omitempty"`
	Password  string            `json:"password,omitempty"`
	BindDN    string            `json:"bindDN,omitempty"`
	Data      map[string]string `json:"data,omitempty"`
	ExpiresAt time.Time         `json:"expiresAt"`
}

type externalCredentialBackend interface {
	issue(context.Context, uuid.UUID, int) (externalCredential, error)
	revoke(context.Context, uuid.UUID) error
}

type renewableCredentialBackend interface {
	renew(context.Context, uuid.UUID, int) (time.Time, error)
}

type externalEngine struct {
	backend     externalCredentialBackend
	destination string
}

func (e *externalEngine) renewable() bool {
	_, ok := e.backend.(renewableCredentialBackend)
	return ok
}

func readEngineConfig(file string, config any) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return errors.New("credential engine configuration unavailable")
	}
	defer clear(raw)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(config) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return errors.New("invalid credential engine configuration")
	}
	return nil
}

func engineRoots(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(caFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(raw) {
		return nil, errors.New("credential engine CA unavailable")
	}
	return roots, nil
}

func credentialDestination(scope ...string) string {
	hash := sha256.Sum256([]byte(strings.Join(scope, "\x00")))
	return hex.EncodeToString(hash[:])
}

func credentialUsername(id uuid.UUID) string {
	return "cns-" + strings.ToLower(base32.StdEncoding.EncodeToString(id[:10]))
}

func credentialPassword() string {
	raw := make([]byte, 32)
	rand.Read(raw)
	defer clear(raw)
	return "Cns1!" + base64.RawURLEncoding.EncodeToString(raw)
}

func (e *externalEngine) register(handle func(string, http.HandlerFunc), service *manager.Manager, route, path string) {
	handle("POST /v1/projects/{project}/"+route, func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			TTL int `json:"ttlSeconds"`
		}
		if err := readBody(w, r, &input); err != nil {
			writeResult(w, nil, err)
			return
		}
		result, err := e.issueLease(r.Context(), service, r.PathValue("project"), path, input.TTL)
		writeResult(w, result, err)
	})
	handle("DELETE /v1/projects/{project}/"+route+"/{lease}", func(w http.ResponseWriter, r *http.Request) {
		_, err := e.changeLease(r.Context(), service, r.PathValue("project"), path, r.PathValue("lease"), "revoke", 0)
		writeResult(w, nil, err)
	})
	if e.renewable() {
		handle("POST /v1/projects/{project}/"+route+"/{lease}/renew", func(w http.ResponseWriter, r *http.Request) {
			var input struct {
				TTL int `json:"ttlSeconds"`
			}
			if err := readBody(w, r, &input); err != nil {
				writeResult(w, nil, err)
				return
			}
			expiry, err := e.changeLease(r.Context(), service, r.PathValue("project"), path, r.PathValue("lease"), "renew", input.TTL)
			writeResult(w, map[string]time.Time{"expiresAt": expiry}, err)
		})
	}
}

func (e *externalEngine) issueLease(ctx context.Context, service *manager.Manager, project, path string, ttl int) (externalCredential, error) {
	if ttl < 60 || ttl > 900 {
		return externalCredential{}, status.Error(codes.InvalidArgument, "TTL must be between 60 and 900 seconds")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	id := uuid.New()
	var result externalCredential
	var issued bool
	err := service.IssueExternalCredential(ctx, project, path, e.destination, id, func() (time.Time, error) {
		var err error
		result, err = e.backend.issue(ctx, id, ttl)
		issued = err == nil
		return result.ExpiresAt, err
	})
	if issued && err != nil {
		cleanup, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		_ = e.backend.revoke(cleanup, id)
	}
	result.ID = id.String()
	return result, err
}

func (e *externalEngine) changeLease(ctx context.Context, service *manager.Manager, project, path, rawID, action string, ttl int) (time.Time, error) {
	id, err := uuid.Parse(rawID)
	if err != nil || id == uuid.Nil || id.String() != rawID {
		return time.Time{}, status.Error(codes.InvalidArgument, "invalid lease id")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if action == "revoke" {
		return time.Time{}, service.RevokeExternalCredential(ctx, project, path, e.destination, id, func() error { return e.backend.revoke(ctx, id) })
	}
	backend, ok := e.backend.(renewableCredentialBackend)
	if !ok {
		return time.Time{}, status.Error(codes.FailedPrecondition, "external lease is not renewable")
	}
	if ttl < 60 || ttl > 900 {
		return time.Time{}, status.Error(codes.InvalidArgument, "TTL must be between 60 and 900 seconds")
	}
	var expiry time.Time
	err = service.RenewExternalCredential(ctx, project, path, e.destination, id, func() (time.Time, error) {
		var err error
		expiry, err = backend.renew(ctx, id, ttl)
		return expiry, err
	})
	return expiry, err
}

func (e *externalEngine) Sweep(ctx context.Context, service *manager.Manager) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var failed bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := service.SweepExternalCredential(attempt, e.destination, func(id uuid.UUID) error { return e.backend.revoke(attempt, id) })
		cancel()
		if err != nil && !failed && ctx.Err() == nil {
			slog.Warn("external credential cleanup temporarily unavailable")
		}
		failed = err != nil
	}
}
