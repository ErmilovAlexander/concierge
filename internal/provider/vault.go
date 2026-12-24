package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/manager"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type VaultBackend interface {
	Status(context.Context, *emptypb.Empty) (*api.SystemStatus, error)
	IssueVaultSession(context.Context, string, []byte) (manager.VaultSession, error)
	OpenVaultSession(context.Context, string) (manager.VaultSession, error)
	RevokeVaultSession(context.Context, string) error
	ReadSecret(context.Context, *api.ReadSecretRequest) (*api.SecretValue, error)
}

type kubeReviewer func(context.Context, string) (manager.Identity, error)

// Vault installs the subset of API routes used by Vault Secrets Operator.
func Vault(mux *http.ServeMux, service *manager.Manager, review kubeReviewer, engines Engines) {
	var database vaultDatabaseLease
	if engines.Database != nil {
		database = func(ctx context.Context, project, action, lease string, ttl int) (leaseResponse, error) {
			return engines.databaseLease(ctx, service, project, action, lease, ttl)
		}
	}
	v := vaultRoutes(mux, service, review, database)
	v.auditReject = service.AuditSecurityRejection
	v.manager, v.services = service, engines.Services
	if len(v.services) != 0 {
		mux.HandleFunc("GET /v1/dynamic/creds/{service}", v.wrap(v.issueServiceLease))
	}
	transitRoutes("/v1/transit", func(pattern string, fn http.HandlerFunc) { mux.Handle(pattern, v.wrap(fn)) }, service,
		func(r *http.Request) (context.Context, string, error) {
			ctx, session, err := v.session(r)
			return ctx, session.Project, err
		}, func(w http.ResponseWriter, reply any, err error) {
			if err != nil {
				vaultError(w, err)
				return
			}
			vaultJSON(w, http.StatusOK, map[string]any{"data": reply})
		})
}

func vaultRoutes(mux *http.ServeMux, backend VaultBackend, review kubeReviewer, database vaultDatabaseLease) *vaultAPI {
	v := &vaultAPI{backend: backend, review: review, database: database}
	mux.HandleFunc("GET /v1/sys/health", v.wrap(v.health))
	mux.HandleFunc("GET /v1/sys/seal-status", v.wrap(v.sealStatus))
	mux.HandleFunc("POST /v1/auth/kubernetes/login", v.wrap(v.login))
	mux.HandleFunc("PUT /v1/auth/kubernetes/login", v.wrap(v.login))
	mux.HandleFunc("GET /v1/auth/token/lookup-self", v.wrap(v.lookup))
	mux.HandleFunc("POST /v1/auth/token/revoke-self", v.wrap(v.revoke))
	mux.HandleFunc("PUT /v1/auth/token/revoke-self", v.wrap(v.revoke))
	mux.HandleFunc("GET /v1/kv/data/{project}/{secret}", v.wrap(v.read))
	if database != nil {
		mux.HandleFunc("GET /v1/database/creds/readonly", v.wrap(v.issueDatabaseLease))
	}
	for _, method := range []string{"POST", "PUT"} {
		mux.HandleFunc(method+" /v1/sys/leases/renew", v.wrap(v.changeLease("renew")))
		mux.HandleFunc(method+" /v1/sys/leases/revoke", v.wrap(v.changeLease("revoke")))
	}
	return v
}

type vaultAPI struct {
	backend     VaultBackend
	review      kubeReviewer
	database    vaultDatabaseLease
	manager     *manager.Manager
	services    map[string]*externalEngine
	auditReject func(context.Context, string, error)
}

func (v *vaultAPI) wrap(next func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Header.Get("X-Vault-Namespace") != "" {
			vaultError(w, status.Error(codes.InvalidArgument, "Vault Enterprise namespaces are unsupported"))
			return
		}
		next(w, r)
	}
}

func vaultJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func vaultError(w http.ResponseWriter, err error) {
	s := status.Convert(err)
	code := http.StatusInternalServerError
	switch s.Code() {
	case codes.InvalidArgument:
		code = http.StatusBadRequest
	case codes.Unauthenticated, codes.PermissionDenied:
		code = http.StatusForbidden
	case codes.NotFound:
		code = http.StatusNotFound
	case codes.ResourceExhausted:
		code = http.StatusTooManyRequests
	case codes.Unavailable, codes.FailedPrecondition:
		code = http.StatusServiceUnavailable
	}
	vaultJSON(w, code, map[string][]string{"errors": {s.Message()}})
}

func (v *vaultAPI) health(w http.ResponseWriter, r *http.Request) {
	result, err := v.backend.Status(r.Context(), &emptypb.Empty{})
	if err != nil {
		vaultError(w, err)
		return
	}
	code := http.StatusOK
	switch {
	case !result.Initialized:
		code = http.StatusNotImplemented
	case result.Sealed:
		code = http.StatusServiceUnavailable
	}
	vaultJSON(w, code, map[string]any{"initialized": result.Initialized, "sealed": result.Sealed,
		"standby": false, "server_time_utc": time.Now().Unix(), "version": "0.1.2"})
}

func (v *vaultAPI) sealStatus(w http.ResponseWriter, r *http.Request) {
	result, err := v.backend.Status(r.Context(), &emptypb.Empty{})
	if err != nil {
		vaultError(w, err)
		return
	}
	vaultJSON(w, http.StatusOK, map[string]any{"initialized": result.Initialized, "sealed": result.Sealed,
		"t": result.Threshold, "progress": result.Progress, "version": "0.1.2"})
}

func (v *vaultAPI) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var body struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}
	input := json.NewDecoder(r.Body)
	input.DisallowUnknownFields()
	if input.Decode(&body) != nil || !errors.Is(input.Decode(new(any)), io.EOF) {
		vaultError(w, status.Error(codes.InvalidArgument, "role and jwt required"))
		return
	}
	identity, err := v.review(r.Context(), body.JWT)
	if err != nil {
		vaultError(w, err)
		return
	}
	jwt := []byte(body.JWT)
	defer clear(jwt)
	session, err := v.backend.IssueVaultSession(manager.WithIdentity(r.Context(), identity), body.Role, jwt)
	if err != nil {
		vaultError(w, err)
		return
	}
	vaultJSON(w, http.StatusOK, map[string]any{"auth": map[string]any{
		"client_token": session.Token, "accessor": session.Accessor, "renewable": false,
		"lease_duration": int(time.Until(session.ExpiresAt).Seconds()), "token_type": "service",
	}})
}

func vaultToken(r *http.Request) string {
	headers := r.Header.Values("X-Vault-Token")
	if len(headers) != 1 {
		return ""
	}
	return headers[0]
}

func (v *vaultAPI) session(r *http.Request) (context.Context, manager.VaultSession, error) {
	session, err := v.backend.OpenVaultSession(r.Context(), vaultToken(r))
	if err != nil {
		if v.auditReject != nil && status.Code(err) == codes.Unauthenticated {
			v.auditReject(r.Context(), "vault", err)
		}
		return nil, manager.VaultSession{}, err
	}
	defer clear(session.JWT)
	identity, err := v.review(r.Context(), string(session.JWT))
	if err != nil {
		return nil, manager.VaultSession{}, err
	}
	if identity.Principal != session.Principal {
		return nil, manager.VaultSession{}, status.Error(codes.PermissionDenied, "service account changed")
	}
	session.JWT = nil
	return manager.WithIdentity(r.Context(), identity), session, nil
}

func (v *vaultAPI) lookup(w http.ResponseWriter, r *http.Request) {
	_, session, err := v.session(r)
	if err != nil {
		vaultError(w, err)
		return
	}
	vaultJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"accessor": session.Accessor, "ttl": int(time.Until(session.ExpiresAt).Seconds()),
		"renewable": false, "type": "service",
	}})
}

func (v *vaultAPI) revoke(w http.ResponseWriter, r *http.Request) {
	if err := v.backend.RevokeVaultSession(r.Context(), vaultToken(r)); err != nil {
		vaultError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (v *vaultAPI) read(w http.ResponseWriter, r *http.Request) {
	ctx, session, err := v.session(r)
	if err != nil {
		vaultError(w, err)
		return
	}
	if session.Project != r.PathValue("project") {
		vaultError(w, status.Error(codes.PermissionDenied, "client token is scoped to a different project"))
		return
	}
	var version uint64
	if requested := r.URL.Query().Get("version"); requested != "" {
		version, err = strconv.ParseUint(requested, 10, 64)
		if err != nil {
			vaultError(w, status.Error(codes.InvalidArgument, "invalid secret version"))
			return
		}
	}
	reply, err := v.backend.ReadSecret(ctx, &api.ReadSecretRequest{
		ProjectId: session.Project, Name: r.PathValue("secret"), Version: version,
	})
	if err != nil {
		vaultError(w, err)
		return
	}
	defer clear(reply.Value)
	vaultJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"data": vaultData(reply.Value), "metadata": map[string]any{
			"version": reply.Version.Number, "created_time": reply.Version.CreatedAt.AsTime().Format(time.RFC3339Nano),
			"deletion_time": "", "destroyed": false,
		},
	}})
}

func vaultData(value []byte) any {
	if !utf8.Valid(value) {
		return map[string]any{"value_base64": base64.StdEncoding.EncodeToString(value)}
	}
	var data map[string]json.RawMessage
	if bytes.HasPrefix(bytes.TrimSpace(value), []byte("{")) && json.Unmarshal(value, &data) == nil {
		return data
	}
	return map[string]any{"value": string(value)}
}
