package manager

import (
	"context"
	"errors"
	"math/big"
	"time"

	api "example.com/secret-manager/gen/manager/v1"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type CertificateState struct {
	Serial    string
	ExpiresAt time.Time
	RevokedAt *time.Time
}

func (m *Manager) IssueCertificate(ctx context.Context, rawID string, issuer [32]byte, issue func() (CertificateState, error)) error {
	project, err := projectID(rawID)
	if err != nil {
		return err
	}
	return m.audited(ctx, project, auditData{Action: "pki.issue", Name: CertificatePath}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorizePath(ctx, tx, project, CertificatePath, api.Role_ROLE_READER); err != nil {
			return err
		}
		return m.withKey(ctx, tx, func(_ uuid.UUID, _ []byte) error {
			cert, err := issue()
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO pki_certificates (issuer,serial,project_id,expires_at) VALUES ($1,$2,$3,$4)`, issuer[:], cert.Serial, project, cert.ExpiresAt)
			return err
		})
	})
}

func (m *Manager) RevokeCertificate(ctx context.Context, rawID string, issuer [32]byte, serial string) error {
	project, err := projectID(rawID)
	if err != nil {
		return err
	}
	n, ok := new(big.Int).SetString(serial, 16)
	if !ok || n.Sign() <= 0 || n.BitLen() > 159 || n.Text(16) != serial {
		return status.Error(codes.InvalidArgument, "invalid certificate serial")
	}
	return m.audited(ctx, project, auditData{Action: "pki.revoke", Name: serial}, func(tx pgx.Tx, _ *auditData) error {
		if err := m.authorize(ctx, tx, project, api.Role_ROLE_ADMIN); err != nil {
			return err
		}
		updated, err := tx.Exec(ctx, `UPDATE pki_certificates SET revoked_at=coalesce(revoked_at,clock_timestamp())
			WHERE issuer=$1 AND serial=$2 AND project_id=$3 AND expires_at>now()`, issuer[:], serial, project)
		if err == nil && updated.RowsAffected() == 0 {
			return status.Error(codes.NotFound, "active certificate not found")
		}
		return err
	})
}

func (m *Manager) CertificateStatus(ctx context.Context, issuer [32]byte, serial string) (CertificateState, error) {
	var result CertificateState
	err := m.db.QueryRow(ctx, `SELECT serial,expires_at,revoked_at FROM pki_certificates
		WHERE issuer=$1 AND serial=$2`, issuer[:], serial).Scan(&result.Serial, &result.ExpiresAt, &result.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return CertificateState{}, nil
	}
	return result, err
}

func (m *Manager) RevokedCertificates(ctx context.Context, issuer [32]byte) ([]CertificateState, error) {
	rows, err := m.db.Query(ctx, `SELECT serial,expires_at,revoked_at FROM pki_certificates
		WHERE issuer=$1 AND revoked_at IS NOT NULL AND expires_at>now() ORDER BY serial`, issuer[:])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []CertificateState
	for rows.Next() {
		var record CertificateState
		if err := rows.Scan(&record.Serial, &record.ExpiresAt, &record.RevokedAt); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func (m *Manager) NextCRLNumber(ctx context.Context) (int64, error) {
	var number int64
	err := m.db.QueryRow(ctx, `SELECT nextval('pki_crl_number')`).Scan(&number)
	return number, err
}
