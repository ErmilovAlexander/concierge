package manager

import (
	"context"
	"strings"

	api "example.com/secret-manager/gen/manager/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const DatabasePath = "database/readonly"
const CertificatePath = "pki/client"
const KubernetesTokenPath = "kubernetes/token"
const SSHCertificatePath = "ssh/client"
const LDAPCredentialPath = "ldap/login"
const MySQLCredentialPath = "database/mysql/readonly"

type PathGrant struct {
	Path      string `json:"path"`
	Principal string `json:"principal"`
	Role      string `json:"role"`
}

func validPath(path string) bool {
	if path == DatabasePath || path == CertificatePath || path == KubernetesTokenPath || path == SSHCertificatePath ||
		path == LDAPCredentialPath || path == MySQLCredentialPath {
		return true
	}
	for _, prefix := range []string{"kv/", "transit/encrypt/", "transit/decrypt/", "credentials/"} {
		if name, ok := strings.CutPrefix(path, prefix); ok {
			return ValidName(name)
		}
	}
	return false
}

func (m *Manager) PathGrants(ctx context.Context, rawID string) ([]PathGrant, error) {
	id, err := projectID(rawID)
	if err != nil {
		return nil, err
	}
	grants := []PathGrant{}
	err = m.audited(ctx, id, auditData{Action: "path-grant.list"}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorize(ctx, tx, id, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT path,principal,role FROM path_grants WHERE project_id=$1 ORDER BY path,principal", id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var grant PathGrant
			var role int16
			if err := rows.Scan(&grant.Path, &grant.Principal, &role); err != nil {
				return err
			}
			grant.Role = api.Role(role).String()
			grants = append(grants, grant)
		}
		return rows.Err()
	})
	return grants, err
}

func (m *Manager) ChangePathGrant(ctx context.Context, rawID string, grant PathGrant, remove bool) error {
	id, err := projectID(rawID)
	if err != nil {
		return err
	}
	role := api.Role(api.Role_value[grant.Role])
	if !ValidPrincipal(grant.Principal) || !validPath(grant.Path) ||
		(!remove && role != api.Role_ROLE_READER && (role != api.Role_ROLE_WRITER || !strings.HasPrefix(grant.Path, "kv/"))) {
		return status.Error(codes.InvalidArgument, "invalid principal, exact path or role")
	}
	action := "path-grant.set"
	if remove {
		action = "path-grant.delete"
	}
	return m.audited(ctx, id, auditData{Action: action, Name: grant.Path}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorize(ctx, tx, id, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		if remove {
			_, err := tx.Exec(ctx, "DELETE FROM path_grants WHERE project_id=$1 AND principal=$2 AND path=$3", id, grant.Principal, grant.Path)
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO path_grants(project_id,principal,path,role) VALUES($1,$2,$3,$4)
			ON CONFLICT(project_id,principal,path) DO UPDATE SET role=excluded.role`, id, grant.Principal, grant.Path, int16(role))
		return err
	})
}

func (m *Manager) UseEngine(ctx context.Context, rawID, path, action string, op func(context.Context) error) error {
	return m.UseEngineInNamespace(ctx, rawID, path, action, "", op)
}

func (m *Manager) UseEngineInNamespace(ctx context.Context, rawID, path, action, namespace string, op func(context.Context) error) error {
	id, err := projectID(rawID)
	if err != nil {
		return err
	}
	return m.audited(ctx, id, auditData{Action: action, Name: path}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorizeProject(ctx, tx, id, path, api.Role_ROLE_READER, action != "database.lease.revoke"); err != nil {
			return err
		}
		if namespace != "" {
			var assigned string
			if err := tx.QueryRow(ctx, "SELECT namespace FROM projects WHERE id=$1 FOR SHARE", id).Scan(&assigned); err != nil {
				return err
			}
			if assigned != namespace {
				return status.Error(codes.PermissionDenied, "engine is configured for a different namespace")
			}
		}
		return m.withKey(ctx, tx, func(_ uuid.UUID, _ []byte) error { return op(ctx) })
	})
}
