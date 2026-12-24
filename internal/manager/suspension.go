package manager

import (
	"context"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func ensureActiveProject(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	var active bool
	// The lock orders suspension and all data operations for this project across replicas.
	if err := tx.QueryRow(ctx, `SELECT suspended_at IS NULL FROM projects WHERE id=$1 FOR SHARE`, id).Scan(&active); err != nil {
		return err
	}
	if !active {
		return status.Error(codes.PermissionDenied, "project is suspended")
	}
	return nil
}

func (m *Manager) SetProjectSuspension(ctx context.Context, req *api.SetProjectSuspensionRequest) (*api.Project, error) {
	id, err := projectID(req.GetProjectId())
	if err != nil {
		return nil, err
	}
	if req.Suspended == nil {
		return nil, status.Error(codes.InvalidArgument, "suspended must be set explicitly")
	}
	action := "project.resume"
	if req.GetSuspended() {
		action = "project.suspend"
	}
	result := &api.Project{Id: id.String()}
	err = m.audited(ctx, id, auditData{Action: action}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorize(ctx, tx, id, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		var suspended *time.Time
		err := tx.QueryRow(ctx, `UPDATE projects SET suspended_at = CASE WHEN $2 THEN coalesce(suspended_at,clock_timestamp()) END
			WHERE id=$1 RETURNING name,environment,namespace,suspended_at`, id, req.GetSuspended()).
			Scan(&result.Name, &result.Environment, &result.Namespace, &suspended)
		if err == nil && suspended != nil {
			result.SuspendedAt = timestamppb.New(*suspended)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
