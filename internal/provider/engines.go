package provider

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"example.com/secret-manager/internal/manager"
	"github.com/google/uuid"
	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Engines struct {
	Database   *pgxpool.Pool
	Issuer     *Issuer
	Kubernetes *KubernetesEngine
	SSH        *SSHIssuer
	LDAP       *externalEngine
	MySQL      *externalEngine
	Services   map[string]*externalEngine
}

func OpenLeaseDatabase(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.TLSConfig == nil || cfg.ConnConfig.TLSConfig.InsecureSkipVerify ||
		len(cfg.ConnConfig.Fallbacks) != 0 {
		return nil, errors.New("lease database requires verified TLS and a single endpoint")
	}
	cfg.MaxConns = 8
	return pgxpool.NewWithConfig(ctx, cfg)
}

func (e Engines) Sweep(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var failed bool
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
			_, err := e.Database.Exec(attempt, "SELECT concierge_leases.sweep()")
			cancel()
			if err != nil && !failed && ctx.Err() == nil {
				slog.Warn("database lease cleanup temporarily unavailable")
			}
			failed = err != nil
		}
	}
}

func readBody(w http.ResponseWriter, r *http.Request, input any) error {
	return readJSON(w, r, input, 24<<10)
}

func readJSON(w http.ResponseWriter, r *http.Request, input any, limit int64) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil {
		return status.Error(codes.InvalidArgument, "invalid request body")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return status.Error(codes.InvalidArgument, "request must contain one JSON value")
	}
	return nil
}

func writeResult(w http.ResponseWriter, reply any, err error) {
	if err == nil && reply == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		s := status.Convert(err)
		w.WriteHeader(runtime.HTTPStatusFromCode(s.Code()))
		reply = map[string]any{"code": s.Code(), "message": s.Message()}
	}
	_ = json.NewEncoder(w).Encode(reply)
}

func (e Engines) Routes(mux *http.ServeMux, m *manager.Manager, auth func(http.Handler) http.Handler) {
	handle := func(pattern string, fn http.HandlerFunc) { mux.Handle(pattern, auth(fn)) }
	handle("GET /v1/projects/{project}/path-grants", func(w http.ResponseWriter, r *http.Request) {
		grants, err := m.PathGrants(r.Context(), r.PathValue("project"))
		writeResult(w, grants, err)
	})
	for _, method := range []string{"PUT", "DELETE"} {
		handle(method+" /v1/projects/{project}/path-grants", func(w http.ResponseWriter, r *http.Request) {
			var grant manager.PathGrant
			err := readBody(w, r, &grant)
			if err == nil {
				err = m.ChangePathGrant(r.Context(), r.PathValue("project"), grant, r.Method == "DELETE")
			}
			writeResult(w, nil, err)
		})
	}
	handle("GET /v1/engines", func(w http.ResponseWriter, _ *http.Request) {
		writeResult(w, map[string]bool{"database": e.Database != nil, "pki": e.Issuer != nil, "transit": true,
			"kubernetes": e.Kubernetes != nil, "ssh": e.SSH != nil, "ldap": e.LDAP != nil, "mysql": e.MySQL != nil,
			"services": len(e.Services) != 0}, nil)
	})
	if e.LDAP != nil {
		e.LDAP.register(handle, m, "ldap/leases", manager.LDAPCredentialPath)
	}
	if e.MySQL != nil {
		e.MySQL.register(handle, m, "mysql/leases", manager.MySQLCredentialPath)
	}
	for name, service := range e.Services {
		service.register(handle, m, "credentials/"+name+"/leases", "credentials/"+name)
	}
	if e.Kubernetes != nil {
		handle("POST /v1/projects/{project}/kubernetes/token", e.Kubernetes.token(m))
	}
	if e.SSH != nil {
		handle("POST /v1/projects/{project}/ssh/sign", e.SSH.sign(m))
	}
	transitRoutes("/v1/projects/{project}/transit", handle, m, func(r *http.Request) (context.Context, string, error) {
		return r.Context(), r.PathValue("project"), nil
	}, writeResult)
	for prefix, action := range map[string]string{
		"POST /v1/projects/{project}/database/leases":               "issue",
		"POST /v1/projects/{project}/database/leases/{lease}/renew": "renew",
		"DELETE /v1/projects/{project}/database/leases/{lease}":     "revoke",
	} {
		handle(prefix, func(w http.ResponseWriter, r *http.Request) { e.lease(w, r, m, action) })
	}
	handle("POST /v1/projects/{project}/pki/client", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			CSR string `json:"csr"`
			TTL int    `json:"ttlSeconds"`
		}
		err := readBody(w, r, &request)
		var result certificateResponse
		project := r.PathValue("project")
		if err == nil {
			if e.Issuer == nil {
				err = status.Error(codes.FailedPrecondition, "certificate issuer disabled")
			} else {
				err = m.IssueCertificate(r.Context(), project, e.Issuer.fingerprint(), func() (manager.CertificateState, error) {
					var err error
					result, err = e.Issuer.issue(request.CSR, request.TTL, project, manager.Actor(r.Context()).Principal)
					return manager.CertificateState{Serial: result.Serial, ExpiresAt: result.ExpiresAt}, err
				})
			}
		}
		writeResult(w, result, err)
	})
	if e.Issuer != nil {
		handle("DELETE /v1/projects/{project}/pki/client/{serial}", func(w http.ResponseWriter, r *http.Request) {
			writeResult(w, nil, m.RevokeCertificate(r.Context(), r.PathValue("project"), e.Issuer.fingerprint(), r.PathValue("serial")))
		})
		if e.Issuer.revocationOrigin != "" {
			mux.HandleFunc("GET /v1/pki/crl", e.Issuer.crlHandler(m))
			mux.HandleFunc("POST /v1/pki/ocsp", e.Issuer.ocspHandler(m))
			mux.HandleFunc("GET /v1/pki/ocsp/{request...}", e.Issuer.ocspHandler(m))
		}
	}
}

func (e Engines) RunExternalCleanup(ctx context.Context, m *manager.Manager) {
	for _, backend := range []*externalEngine{e.LDAP, e.MySQL} {
		if backend != nil {
			go backend.Sweep(ctx, m)
		}
	}
	for _, backend := range e.Services {
		go backend.Sweep(ctx, m)
	}
}

type leaseResponse struct {
	ID        string    `json:"id"`
	Username  string    `json:"username,omitempty"`
	Password  string    `json:"password,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (e Engines) lease(w http.ResponseWriter, r *http.Request, m *manager.Manager, action string) {
	var request struct {
		TTL int `json:"ttlSeconds"`
	}
	if action != "revoke" {
		if err := readBody(w, r, &request); err != nil {
			writeResult(w, nil, err)
			return
		}
	}
	reply, err := e.databaseLease(r.Context(), m, r.PathValue("project"), action, r.PathValue("lease"), request.TTL)
	if action == "revoke" || err != nil {
		writeResult(w, nil, err)
		return
	}
	writeResult(w, reply, nil)
}

func (e Engines) databaseLease(ctx context.Context, m *manager.Manager, project, action, rawID string, ttl int) (leaseResponse, error) {
	principal := manager.Actor(ctx).Principal
	if action != "revoke" && (ttl < 5 || ttl > 900) {
		return leaseResponse{}, status.Error(codes.InvalidArgument, "TTL must be between 5 and 900 seconds")
	}
	var id uuid.UUID
	if action == "issue" {
		id = uuid.New()
	} else {
		var err error
		id, err = uuid.Parse(rawID)
		if err != nil || id == uuid.Nil || id.String() != rawID {
			return leaseResponse{}, status.Error(codes.InvalidArgument, "invalid lease id")
		}
	}
	reply := leaseResponse{ID: id.String()}
	attempted := false
	err := m.UseEngine(ctx, project, manager.DatabasePath, "database.lease."+action, func(ctx context.Context) error {
		if e.Database == nil {
			return status.Error(codes.FailedPrecondition, "database engine disabled")
		}
		attempted = true
		switch action {
		case "issue":
			raw := make([]byte, 32)
			rand.Read(raw)
			reply.Password = base64.RawURLEncoding.EncodeToString(raw)
			clear(raw)
			err := e.Database.QueryRow(ctx, "SELECT username, expiry FROM concierge_leases.issue($1,$2::text::uuid,$3,$4,$5)",
				id, project, principal, reply.Password, ttl).Scan(&reply.Username, &reply.ExpiresAt)
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "53400" {
				return status.Error(codes.ResourceExhausted, "active lease limit reached")
			}
			return leaseDBError(err)
		case "renew":
			var expiry *time.Time
			err := e.Database.QueryRow(ctx, "SELECT concierge_leases.renew($1,$2::text::uuid,$3,$4)",
				id, project, principal, ttl).Scan(&expiry)
			if err != nil {
				return leaseDBError(err)
			}
			if expiry == nil {
				return status.Error(codes.NotFound, "active lease not found")
			}
			reply.ExpiresAt = *expiry
			return nil
		default:
			var revoked bool
			err := e.Database.QueryRow(ctx, "SELECT concierge_leases.revoke($1,$2::text::uuid,$3)", id, project, principal).Scan(&revoked)
			if err == nil && !revoked {
				return status.Error(codes.NotFound, "lease not found")
			}
			return leaseDBError(err)
		}
	})
	if err != nil {
		if attempted && action == "issue" {
			// Publication may have reached PostgreSQL even if the request or audit failed.
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			defer cancel()
			_, _ = e.Database.Exec(cleanup, "SELECT concierge_leases.revoke($1,$2::text::uuid,$3)", id, project, principal)
		}
		return leaseResponse{}, err
	}
	return reply, nil
}

func leaseDBError(err error) error {
	if err == nil {
		return nil
	}
	return status.Error(codes.Unavailable, "lease database operation failed")
}
