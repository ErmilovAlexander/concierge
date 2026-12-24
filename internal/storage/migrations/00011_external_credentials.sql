-- +goose Up
ALTER TABLE path_grants DROP CONSTRAINT path_grants_path_check;
ALTER TABLE path_grants ADD CONSTRAINT path_grants_path_check CHECK (
    path ~ '^(kv/[a-z0-9][a-z0-9-]{0,62}|database/(readonly|mysql/readonly)|pki/client|transit/(encrypt|decrypt)/[a-z0-9][a-z0-9-]{0,62}|kubernetes/token|ssh/client|ldap/login|credentials/[a-z0-9][a-z0-9-]{0,62})$'
);

CREATE TABLE external_credential_leases (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects (id),
    principal text NOT NULL,
    backend text NOT NULL,
    expires_at timestamptz NOT NULL,
    retry_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX external_credential_leases_expiry ON external_credential_leases (backend, expires_at, retry_at);

-- +goose Down
DROP TABLE external_credential_leases;
ALTER TABLE path_grants DROP CONSTRAINT path_grants_path_check;
ALTER TABLE path_grants ADD CONSTRAINT path_grants_path_check CHECK (
    path ~ '^(kv/[a-z0-9][a-z0-9-]{0,62}|database/readonly|pki/client|transit/(encrypt|decrypt)/[a-z0-9][a-z0-9-]{0,62}|kubernetes/token|ssh/client)$'
);
