package manager

import (
	"context"
	"errors"
	"math"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const destroyVersionAction = "secret.version.destroy"
const restoreVersionAction = "secret.version.restore"

func (m *Manager) DeleteVersion(ctx context.Context, req *api.SecretVersionRequest) (*api.Version, error) {
	return m.changeVersion(ctx, req, api.Role_ROLE_WRITER, "secret.version.delete",
		"deleted_at=coalesce(deleted_at,clock_timestamp())")
}

func (m *Manager) RestoreVersion(ctx context.Context, req *api.SecretVersionRequest) (*api.Version, error) {
	return m.changeVersion(ctx, req, api.Role_ROLE_WRITER, restoreVersionAction, "deleted_at=NULL")
}

func (m *Manager) DestroyVersion(ctx context.Context, req *api.SecretVersionRequest) (*api.Version, error) {
	return m.changeVersion(ctx, req, api.Role_ROLE_ADMIN, destroyVersionAction,
		"destroyed=true,deleted_at=coalesce(deleted_at,clock_timestamp()),ciphertext=NULL,wrapped_dek=NULL")
}

func (m *Manager) changeVersion(ctx context.Context, req *api.SecretVersionRequest, role api.Role, action, change string) (*api.Version, error) {
	project, err := secretRef(req.GetProjectId(), req.GetName())
	if err != nil {
		return nil, err
	}
	if req.Version == 0 || req.Version > math.MaxInt64 {
		return nil, status.Error(codes.InvalidArgument, "invalid version")
	}
	result := &api.Version{Number: req.Version}
	err = m.audited(ctx, project, auditData{Action: action, Name: req.Name, Version: req.Version}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorizePath(ctx, tx, project, "kv/"+req.Name, role); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(keyID uuid.UUID, _ []byte) error {
			id, _, err := findSecret(ctx, tx, project, req.Name, true)
			if errors.Is(err, pgx.ErrNoRows) {
				return status.Error(codes.NotFound, "secret not found")
			}
			if err != nil {
				return err
			}
			var generation uuid.UUID
			var destroyed, expired bool
			err = tx.QueryRow(ctx, `SELECT kek_id,destroyed,coalesce(expires_at<=clock_timestamp(),false) FROM secret_versions
				WHERE secret_id=$1 AND version=$2 FOR UPDATE`, id, int64(req.Version)).Scan(&generation, &destroyed, &expired)
			if errors.Is(err, pgx.ErrNoRows) {
				return status.Error(codes.NotFound, "version not found")
			}
			if err != nil {
				return err
			}
			if generation != keyID || (destroyed && action != destroyVersionAction) || (expired && action == restoreVersionAction) {
				return status.Error(codes.FailedPrecondition, "version lifecycle change is unavailable")
			}
			var created time.Time
			var original int64
			var deleted, expiry *time.Time
			// Each update fragment is supplied by the three methods above.
			err = tx.QueryRow(ctx, `UPDATE secret_versions SET `+change+`
				WHERE secret_id=$1 AND version=$2
				RETURNING created_at,coalesce(rolled_back_from,0),encryption_suite,deleted_at,destroyed,expires_at`,
				id, int64(req.Version)).Scan(&created, &original, &result.EncryptionSuite, &deleted, &result.Destroyed, &expiry)
			if err != nil {
				return err
			}
			result.CreatedAt, result.RolledBackFrom = timestamppb.New(created), uint64(original)
			if deleted != nil {
				result.DeletedAt = timestamppb.New(*deleted)
			}
			result.ExpiresAt = optionalTimestamp(expiry)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
