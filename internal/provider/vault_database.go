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
	return vaultLeaseReply{
		RequestID: uuid.NewString(), LeaseID: vaultDatabasePrefix + lease.ID, Renewable: true,
		LeaseDuration: max(0, int(math.Ceil(time.Until(lease.ExpiresAt).Seconds()))),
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

func (v *vaultAPI) changeDatabaseLease(action string) http.HandlerFunc {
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
		id, ok := strings.CutPrefix(body.ID, vaultDatabasePrefix)
		if !ok || id == "" {
			vaultError(w, status.Error(codes.InvalidArgument, "invalid database lease id"))
			return
		}
		if body.Increment == 0 {
			body.Increment = vaultDatabaseTTL
		}
		lease, err := v.database(ctx, session.Project, action, id, body.Increment)
		if err != nil {
			vaultError(w, err)
			return
		}
		if action == "revoke" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		vaultJSON(w, http.StatusOK, vaultLease(lease))
	}
}
