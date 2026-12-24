package provider

import (
	"context"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const vaultDatabasePrefix = "database/creds/readonly/"
const vaultServicePrefix = "dynamic/creds/"
const vaultDatabaseTTL = 120

type vaultDatabaseLease func(ctx context.Context, project, action, id string, ttl int) (leaseResponse, error)

type vaultLeaseReply struct {
	RequestID     string            `json:"request_id"`
	LeaseID       string            `json:"lease_id"`
	Renewable     bool              `json:"renewable"`
	LeaseDuration int               `json:"lease_duration"`
	Data          map[string]string `json:"data,omitempty"`
}

func vaultLease(lease leaseResponse) vaultLeaseReply {
	return newVaultLease(vaultDatabasePrefix+lease.ID, lease.ExpiresAt, true)
}

func newVaultLease(id string, expiresAt time.Time, renewable bool) vaultLeaseReply {
	return vaultLeaseReply{
		RequestID: uuid.NewString(), LeaseID: id, Renewable: renewable,
		LeaseDuration: max(0, int(math.Ceil(time.Until(expiresAt).Seconds()))),
	}
}

func (v *vaultAPI) issueDatabaseLease(w http.ResponseWriter, r *http.Request) {
	ctx, session, err := v.session(r)
	if err != nil {
		vaultError(w, err)
		return
	}
	lease, err := v.database(ctx, session.Project, "issue", "", vaultDatabaseTTL)
	if err != nil {
		vaultError(w, err)
		return
	}
	result := vaultLease(lease)
	result.Data = map[string]string{"username": lease.Username, "password": lease.Password}
	vaultJSON(w, http.StatusOK, result)
}

func (v *vaultAPI) issueServiceLease(w http.ResponseWriter, r *http.Request) {
	ctx, session, err := v.session(r)
	if err != nil {
		vaultError(w, err)
		return
	}
	name := r.PathValue("service")
	engine := v.services[name]
	if engine == nil {
		vaultError(w, status.Error(codes.NotFound, "credential provider not found"))
		return
	}
	lease, err := engine.issueLease(ctx, v.manager, session.Project, "credentials/"+name, vaultDatabaseTTL)
	if err != nil {
		vaultError(w, err)
		return
	}
	result := newVaultLease(vaultServicePrefix+name+"/"+lease.ID, lease.ExpiresAt, engine.renewable())
	result.Data = lease.Data
	vaultJSON(w, http.StatusOK, result)
}

func (v *vaultAPI) changeLease(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, session, err := v.session(r)
		if err != nil {
			vaultError(w, err)
			return
		}
		var body struct {
			ID        string `json:"lease_id"`
			Increment int    `json:"increment"`
		}
		if err := readBody(w, r, &body); err != nil {
			vaultError(w, err)
			return
		}
		if body.Increment == 0 {
			body.Increment = vaultDatabaseTTL
		}
		lease, err := v.updateLease(ctx, session.Project, action, body.ID, body.Increment)
		if err != nil {
			vaultError(w, err)
			return
		}
		if action == "revoke" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		vaultJSON(w, http.StatusOK, lease)
	}
}

func (v *vaultAPI) updateLease(ctx context.Context, project, action, leaseID string, increment int) (vaultLeaseReply, error) {
	if id, ok := strings.CutPrefix(leaseID, vaultDatabasePrefix); ok && v.database != nil && id != "" {
		lease, err := v.database(ctx, project, action, id, increment)
		return vaultLease(lease), err
	}
	if path, ok := strings.CutPrefix(leaseID, vaultServicePrefix); ok {
		name, id, found := strings.Cut(path, "/")
		if engine := v.services[name]; found && id != "" && engine != nil {
			expiry, err := engine.changeLease(ctx, v.manager, project, "credentials/"+name, id, action, increment)
			return newVaultLease(leaseID, expiry, engine.renewable()), err
		}
	}
	return vaultLeaseReply{}, status.Error(codes.InvalidArgument, "invalid credential lease id")
}
