-- +goose Up
CREATE TABLE pki_certificates (
    issuer bytea NOT NULL CHECK (octet_length(issuer)=32),
    serial text NOT NULL CHECK (serial ~ '^[1-9a-f][0-9a-f]{0,39}$'),
    project_id uuid NOT NULL REFERENCES projects (id),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (issuer, serial)
);
CREATE SEQUENCE pki_crl_number;
CREATE INDEX pki_revoked_by_issuer ON pki_certificates (issuer, expires_at) WHERE revoked_at IS NOT NULL;

-- +goose Down
DROP SEQUENCE pki_crl_number;
DROP TABLE pki_certificates;
