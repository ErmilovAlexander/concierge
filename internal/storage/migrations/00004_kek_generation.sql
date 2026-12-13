-- +goose Up
ALTER TABLE secret_versions ADD COLUMN kek_id uuid;
ALTER TABLE vault_client_tokens ADD COLUMN kek_id uuid;

-- Existing installations have used a single KEK since initialization.
UPDATE secret_versions SET kek_id = (SELECT setup_id FROM system_state WHERE singleton AND initialized);
UPDATE vault_client_tokens SET kek_id = (SELECT setup_id FROM system_state WHERE singleton AND initialized);

ALTER TABLE secret_versions ALTER COLUMN kek_id SET NOT NULL;
ALTER TABLE vault_client_tokens ALTER COLUMN kek_id SET NOT NULL;

-- +goose Down
ALTER TABLE vault_client_tokens DROP COLUMN kek_id;
ALTER TABLE secret_versions DROP COLUMN kek_id;
