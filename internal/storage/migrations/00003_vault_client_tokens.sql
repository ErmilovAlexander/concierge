-- +goose Up
CREATE TABLE vault_client_tokens (
    id uuid PRIMARY KEY,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    project_id uuid NOT NULL REFERENCES projects (id),
    principal text NOT NULL,
    encryption_suite text NOT NULL CHECK (encryption_suite IN ('aes-256-gcm', 'kuznyechik-mgm')),
    encrypted_jwt bytea NOT NULL,
    wrapped_dek bytea NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX vault_client_tokens_expires ON vault_client_tokens (expires_at);

-- +goose Down
DROP TABLE vault_client_tokens;
