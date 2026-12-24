package manager

import (
	"context"
	"encoding/base64"
	"strings"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (m *Manager) CreateProject(ctx context.Context, req *api.CreateProjectRequest) (*api.Project, error) {
	p := req.GetProject()
	if p == nil || p.Id != "" || p.SuspendedAt != nil || !ValidName(p.Name) || !ValidName(p.Environment) || !ValidName(p.Namespace) {
		return nil, status.Error(codes.InvalidArgument, "project, environment and namespace must be DNS labels")
	}
	id := uuid.New()
	err := m.audited(ctx, id, auditData{Action: "project.create"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.admin(ctx); err != nil {
			return err
		}
		if m.namespaces != nil {
			active, err := m.namespaces.ActiveNamespace(ctx, p.Namespace)
			if err != nil {
				return status.Error(codes.Unavailable, "Kubernetes namespaces unavailable")
			}
			if !active {
				return status.Error(codes.InvalidArgument, "namespace must exist and be active")
			}
		}
		result, err := tx.Exec(ctx, `INSERT INTO projects(id,name,environment,namespace)
			VALUES($1,$2,$3,$4) ON CONFLICT(name,environment,namespace) DO NOTHING`, id, p.Name, p.Environment, p.Namespace)
		if err == nil && result.RowsAffected() == 0 {
			return status.Error(codes.AlreadyExists, "project already exists")
		}
		return err
	})
	return &api.Project{Id: id.String(), Name: p.Name, Environment: p.Environment, Namespace: p.Namespace}, err
}

func (m *Manager) ListNamespaces(ctx context.Context, req *api.ListNamespacesRequest) (*api.ListNamespacesResponse, error) {
	if err := m.admin(ctx); err != nil {
		return nil, err
	}
	if m.namespaces == nil {
		return nil, status.Error(codes.FailedPrecondition, "namespace discovery disabled")
	}
	if len(req.PageToken) > 4096 {
		return nil, status.Error(codes.InvalidArgument, "invalid namespace cursor")
	}
	names, next, err := m.namespaces.ListNamespaces(ctx, req.PageToken)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "Kubernetes namespaces unavailable")
	}
	return &api.ListNamespacesResponse{Namespaces: names, NextPageToken: next}, nil
}

func (m *Manager) ListProjects(ctx context.Context, _ *emptypb.Empty) (*api.ListProjectsResponse, error) {
	actor := Actor(ctx)
	if actor.Principal == "" {
		return nil, status.Error(codes.Unauthenticated, "credential required")
	}
	reply := &api.ListProjectsResponse{}
	err := m.audited(ctx, uuid.Nil, auditData{Action: "project.list"}, func(tx pgx.Tx, _ *auditData) error {
		rows, err := tx.Query(ctx, `SELECT p.id::text,p.name,p.environment,p.namespace,p.suspended_at FROM projects p
			WHERE $1 OR (($2='' OR p.namespace=$2) AND (
				EXISTS (SELECT FROM project_grants g WHERE g.project_id=p.id AND g.principal=ANY($3::text[])) OR
				EXISTS (SELECT FROM path_grants g WHERE g.project_id=p.id AND g.principal=ANY($3::text[]))))
			ORDER BY p.name,p.environment,p.namespace`, m.IsAdmin(actor), actor.Namespace, actor.principals())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := &api.Project{}
			var suspended *time.Time
			if err := rows.Scan(&item.Id, &item.Name, &item.Environment, &item.Namespace, &suspended); err != nil {
				return err
			}
			if suspended != nil {
				item.SuspendedAt = timestamppb.New(*suspended)
			}
			reply.Projects = append(reply.Projects, item)
		}
		return rows.Err()
	})
	return reply, err
}

func (m *Manager) ListGrants(ctx context.Context, req *api.ListGrantsRequest) (*api.ListGrantsResponse, error) {
	id, err := projectID(req.ProjectId)
	if err != nil {
		return nil, err
	}
	reply := &api.ListGrantsResponse{}
	err = m.audited(ctx, id, auditData{Action: "grant.list"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorize(ctx, tx, id, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT principal,role FROM project_grants WHERE project_id=$1 ORDER BY principal", id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			item := &api.Grant{}
			var role int16
			if err := rows.Scan(&item.Principal, &role); err != nil {
				return err
			}
			item.Role = api.Role(role)
			reply.Grants = append(reply.Grants, item)
		}
		return rows.Err()
	})
	return reply, err
}

func (m *Manager) SetGrant(ctx context.Context, req *api.SetGrantRequest) (*emptypb.Empty, error) {
	id, err := projectID(req.ProjectId)
	if err != nil {
		return nil, err
	}
	grant := req.GetGrant()
	if grant == nil || !ValidPrincipal(grant.Principal) || grant.Role < api.Role_ROLE_READER || grant.Role > api.Role_ROLE_ADMIN {
		return nil, status.Error(codes.InvalidArgument, "invalid principal or role")
	}
	err = m.audited(ctx, id, auditData{Action: "grant.set", Name: grant.Principal}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorize(ctx, tx, id, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO project_grants(project_id,principal,role) VALUES($1,$2,$3)
			ON CONFLICT(project_id,principal) DO UPDATE SET role=excluded.role`, id, grant.Principal, int16(grant.Role))
		return err
	})
	return &emptypb.Empty{}, err
}

func (m *Manager) DeleteGrant(ctx context.Context, req *api.DeleteGrantRequest) (*emptypb.Empty, error) {
	id, err := projectID(req.ProjectId)
	if err != nil {
		return nil, err
	}
	if !ValidPrincipal(req.Principal) {
		return nil, status.Error(codes.InvalidArgument, "invalid principal")
	}
	err = m.audited(ctx, id, auditData{Action: "grant.delete", Name: req.Principal}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorize(ctx, tx, id, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM project_grants WHERE project_id=$1 AND principal=$2", id, req.Principal)
		return err
	})
	return &emptypb.Empty{}, err
}

func (m *Manager) SearchAudit(ctx context.Context, req *api.SearchAuditRequest) (*api.SearchAuditResponse, error) {
	var id uuid.UUID
	var project any
	if req.ProjectId != "" {
		var err error
		id, err = projectID(req.ProjectId)
		if err != nil {
			return nil, err
		}
		project = id
	}
	if req.Since != nil && !req.Since.IsValid() {
		return nil, status.Error(codes.InvalidArgument, "invalid start time")
	}
	var cursorTime any
	cursorID := uuid.Nil
	if req.PageToken != "" {
		if len(req.PageToken) > 160 {
			return nil, status.Error(codes.InvalidArgument, "invalid page token")
		}
		decoded, err := base64.RawURLEncoding.DecodeString(req.PageToken)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid page token")
		}
		stamp, rawID, _ := strings.Cut(string(decoded), "|")
		t, timeErr := time.Parse(time.RFC3339Nano, stamp)
		cursorID, err = uuid.Parse(rawID)
		if timeErr != nil || err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid page token")
		}
		cursorTime = t
	}
	var since any
	if req.Since != nil {
		since = req.Since.AsTime()
	}
	reply := &api.SearchAuditResponse{}
	page := limit(req.Limit)
	err := m.audited(ctx, id, auditData{Action: "audit.search"}, func(tx pgx.Tx, _ *auditData) error {
		var err error
		if id == uuid.Nil {
			err = m.admin(ctx)
		} else {
			err = m.authorize(ctx, tx, id, api.Role_ROLE_ADMIN)
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT recorded_at,event_id,event::text FROM audit_logs WHERE (($1::uuid IS NULL AND project_id IS NULL) OR project_id=$1)
			AND ($2='' OR principal=$2) AND ($3='' OR action=$3) AND ($4='' OR secret_name=$4)
			AND ($5='' OR outcome=$5) AND ($6::timestamptz IS NULL OR recorded_at >= $6)
			AND ($7::timestamptz IS NULL OR (recorded_at,event_id) < ($7,$8))
			ORDER BY recorded_at DESC,event_id DESC LIMIT $9`,
			project, req.Principal, req.Action, req.Name, req.Outcome, since, cursorTime, cursorID, page+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		var token string
		for rows.Next() {
			var stamp time.Time
			var eventID uuid.UUID
			item := &api.AuditEvent{}
			if err := rows.Scan(&stamp, &eventID, &item.CloudeventJson); err != nil {
				return err
			}
			if len(reply.Events) == page {
				reply.NextPageToken = token
				break
			}
			reply.Events = append(reply.Events, item)
			token = base64.RawURLEncoding.EncodeToString([]byte(stamp.UTC().Format(time.RFC3339Nano) + "|" + eventID.String()))
		}
		return rows.Err()
	})
	return reply, err
}
