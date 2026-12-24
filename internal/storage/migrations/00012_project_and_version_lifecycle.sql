-- +goose Up
ALTER TABLE projects ADD COLUMN suspended_at timestamptz;
ALTER TABLE secret_versions ADD COLUMN expires_at timestamptz;

-- +goose Down
ALTER TABLE secret_versions DROP COLUMN expires_at;
ALTER TABLE projects DROP COLUMN suspended_at;
