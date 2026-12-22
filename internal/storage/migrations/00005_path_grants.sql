-- +goose Up
CREATE TABLE path_grants (
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    principal text NOT NULL,
    path text NOT NULL CHECK (path ~ '^(kv/[a-z0-9][a-z0-9-]{0,62}|database/readonly|pki/client)$'),
    role smallint NOT NULL CHECK (role IN (1, 2)),
    PRIMARY KEY (project_id, principal, path)
);

-- +goose Down
DROP TABLE path_grants;
