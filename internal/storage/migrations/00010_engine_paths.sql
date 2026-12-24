-- +goose Up
ALTER TABLE path_grants DROP CONSTRAINT path_grants_path_check;
ALTER TABLE path_grants ADD CONSTRAINT path_grants_path_check CHECK (
    path ~ '^(kv/[a-z0-9][a-z0-9-]{0,62}|database/readonly|pki/client|transit/(encrypt|decrypt)/[a-z0-9][a-z0-9-]{0,62}|kubernetes/token|ssh/client)$'
);

-- +goose Down
ALTER TABLE path_grants DROP CONSTRAINT path_grants_path_check;
ALTER TABLE path_grants ADD CONSTRAINT path_grants_path_check CHECK (
    path ~ '^(kv/[a-z0-9][a-z0-9-]{0,62}|database/readonly|pki/client|transit/(encrypt|decrypt)/[a-z0-9][a-z0-9-]{0,62})$'
);
