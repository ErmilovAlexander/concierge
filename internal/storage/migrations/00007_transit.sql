-- +goose Up
ALTER TABLE path_grants DROP CONSTRAINT path_grants_path_check;
ALTER TABLE path_grants ADD CONSTRAINT path_grants_path_check CHECK (
    path ~ '^(kv/[a-z0-9][a-z0-9-]{0,62}|database/readonly|pki/client|transit/(encrypt|decrypt)/[a-z0-9][a-z0-9-]{0,62})$'
);

CREATE TABLE transit_keys (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name text NOT NULL,
    latest_version bigint NOT NULL CHECK (latest_version >= 1),
    UNIQUE (project_id, name)
);

CREATE TABLE transit_key_versions (
    key_id uuid NOT NULL REFERENCES transit_keys (id) ON DELETE CASCADE,
    version bigint NOT NULL CHECK (version >= 1),
    kek_id uuid NOT NULL,
    encryption_suite text NOT NULL CHECK (encryption_suite IN ('aes-256-gcm', 'kuznyechik-mgm')),
    encrypted_key bytea NOT NULL,
    wrapped_dek bytea NOT NULL,
    encryptions bigint NOT NULL DEFAULT 0 CHECK (encryptions BETWEEN 0 AND 4294967295),
    PRIMARY KEY (key_id, version)
);

-- +goose Down
DROP TABLE transit_key_versions, transit_keys;
ALTER TABLE path_grants DROP CONSTRAINT path_grants_path_check;
ALTER TABLE path_grants ADD CONSTRAINT path_grants_path_check CHECK (
    path ~ '^(kv/[a-z0-9][a-z0-9-]{0,62}|database/readonly|pki/client)$'
);
