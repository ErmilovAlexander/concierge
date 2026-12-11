-- +goose Up
ALTER TABLE secret_versions
    ADD COLUMN encryption_suite text NOT NULL DEFAULT 'aes-256-gcm',
    DROP CONSTRAINT secret_versions_wrapped_dek_check,
    ADD CONSTRAINT secret_versions_envelope_check CHECK (
        (encryption_suite = 'aes-256-gcm' AND octet_length(wrapped_dek) = 60 AND octet_length(ciphertext) >= 28) OR
        (encryption_suite = 'kuznyechik-mgm' AND octet_length(wrapped_dek) = 64 AND octet_length(ciphertext) >= 32)
    );

-- +goose Down
-- A database with MGM versions must retain the suite metadata.
ALTER TABLE secret_versions
    ADD CONSTRAINT secret_versions_wrapped_dek_check CHECK (octet_length(wrapped_dek) = 60),
    DROP CONSTRAINT secret_versions_envelope_check,
    DROP COLUMN encryption_suite;
