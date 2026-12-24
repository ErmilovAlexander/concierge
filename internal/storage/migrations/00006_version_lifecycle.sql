-- +goose Up
ALTER TABLE secret_versions
    ADD COLUMN deleted_at timestamptz,
    ADD COLUMN destroyed boolean NOT NULL DEFAULT false,
    ALTER COLUMN ciphertext DROP NOT NULL,
    ALTER COLUMN wrapped_dek DROP NOT NULL,
    ADD CONSTRAINT secret_version_payload CHECK (
        (destroyed AND deleted_at IS NOT NULL AND ciphertext IS NULL AND wrapped_dek IS NULL)
        OR (NOT destroyed AND ciphertext IS NOT NULL AND wrapped_dek IS NOT NULL)
    );

-- +goose Down
-- Destruction is irreversible. SET NOT NULL prevents a downgrade when a destroyed version exists.
ALTER TABLE secret_versions
    ALTER COLUMN ciphertext SET NOT NULL,
    ALTER COLUMN wrapped_dek SET NOT NULL,
    DROP CONSTRAINT secret_version_payload,
    DROP COLUMN deleted_at,
    DROP COLUMN destroyed;
