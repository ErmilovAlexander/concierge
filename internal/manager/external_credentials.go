package manager

import (
	"context"
	"errors"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"example.com/secret-manager/internal/storage"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (m *Manager) IssueExternalCredential(ctx context.Context, rawID, path, backend string, id uuid.UUID, issue func() (time.Time, error)) error {
	project, err := projectID(rawID)
	if err != nil {
		return err
	}
	return m.audited(ctx, project, auditData{Action: "external.lease.issue", Name: path}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorizePath(ctx, tx, project, path, api.Role_ROLE_READER); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(_ uuid.UUID, _ []byte) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "external-lease:"+backend); err != nil {
				return err
			}
			var all, scoped int
			if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE project_id=$2) FROM external_credential_leases
				WHERE backend=$1 AND expires_at>now()`, backend, project).Scan(&all, &scoped); err != nil {
				return err
			}
			if all >= 128 || scoped >= 16 {
				return status.Error(codes.ResourceExhausted, "active lease limit reached")
			}
			expiry, err := issue()
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO external_credential_leases (id,project_id,principal,backend,expires_at)
				VALUES ($1,$2,$3,$4,$5)`, id, project, Actor(ctx).Principal, backend, expiry)
			return err
		})
	})
}

func (m *Manager) RevokeExternalCredential(ctx context.Context, rawID, path, backend string, id uuid.UUID, revoke func() error) error {
	return m.changeExternalCredential(ctx, rawID, path, backend, id, "revoke", func() (time.Time, error) {
		return time.Time{}, revoke()
	})
}

func (m *Manager) RenewExternalCredential(ctx context.Context, rawID, path, backend string, id uuid.UUID, renew func() (time.Time, error)) error {
	return m.changeExternalCredential(ctx, rawID, path, backend, id, "renew", renew)
}

func (m *Manager) changeExternalCredential(ctx context.Context, rawID, path, backend string, id uuid.UUID, action string, op func() (time.Time, error)) error {
	project, err := projectID(rawID)
	if err != nil {
		return err
	}
	return m.audited(ctx, project, auditData{Action: "external.lease." + action, Name: path}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorizeProject(ctx, tx, project, path, api.Role_ROLE_READER, action != "revoke"); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(_ uuid.UUID, _ []byte) error {
			var active bool
			err := tx.QueryRow(ctx, `SELECT expires_at>clock_timestamp() FROM external_credential_leases WHERE id=$1 AND project_id=$2
				AND principal=$3 AND backend=$4 FOR UPDATE`, id, project, Actor(ctx).Principal, backend).Scan(&active)
			if errors.Is(err, pgx.ErrNoRows) {
				return status.Error(codes.NotFound, "external lease not found")
			}
			if err != nil {
				return err
			}
			if action == "renew" && !active {
				return status.Error(codes.NotFound, "external lease expired")
			}
			expiry, err := op()
			if err != nil {
				return err
			}
			if action == "renew" {
				_, err := tx.Exec(ctx, `UPDATE external_credential_leases SET expires_at=$2 WHERE id=$1`, id, expiry)
				return err
			}
			_, err = tx.Exec(ctx, `DELETE FROM external_credential_leases WHERE id=$1`, id)
			return err
		})
	})
}

func (m *Manager) SweepExternalCredential(ctx context.Context, backend string, revoke func(uuid.UUID) error) error {
	tx, err := m.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer storage.Rollback(tx)
	var id uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM external_credential_leases WHERE backend=$1 AND expires_at<=now() AND retry_at<=now()
		ORDER BY retry_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`, backend).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	revokeErr := revoke(id)
	if revokeErr != nil {
		_, err = tx.Exec(ctx, `UPDATE external_credential_leases SET retry_at=now()+interval '1 minute' WHERE id=$1`, id)
	} else {
		_, err = tx.Exec(ctx, `DELETE FROM external_credential_leases WHERE id=$1`, id)
	}
	if err != nil {
		return err
	}
	return errors.Join(tx.Commit(ctx), revokeErr)
}
