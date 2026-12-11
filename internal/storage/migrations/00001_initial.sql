-- +goose Up
CREATE TABLE projects (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (name <> ''),
    environment text NOT NULL CHECK (environment <> ''),
    namespace text NOT NULL CHECK (namespace <> ''),
    UNIQUE (name, environment, namespace)
);

CREATE TABLE secrets (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects (id),
    name text NOT NULL CHECK (name <> ''),
    current_version bigint NOT NULL CHECK (current_version > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (project_id, name)
);

CREATE TABLE secret_versions (
    secret_id uuid NOT NULL REFERENCES secrets (id),
    version bigint NOT NULL CHECK (version > 0),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) >= 28),
    wrapped_dek bytea NOT NULL CHECK (octet_length(wrapped_dek) = 60),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    rolled_back_from bigint,
    PRIMARY KEY (secret_id, version),
    FOREIGN KEY (secret_id, rolled_back_from) REFERENCES secret_versions (secret_id, version),
    CHECK (rolled_back_from IS NULL OR rolled_back_from < version)
);
ALTER TABLE secrets ADD FOREIGN KEY (id, current_version)
    REFERENCES secret_versions (secret_id, version) DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE system_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    initialized boolean NOT NULL DEFAULT false,
    setup_id uuid,
    mode text CHECK (mode IN ('shamir', 'kms-v2')),
    verifier bytea CHECK (octet_length(verifier) = 32),
    threshold integer,
    share_hashes bytea[],
    kms_ciphertext bytea,
    kms_key_id text,
    kms_annotations jsonb,
    CHECK (
        (mode IS NULL AND NOT initialized AND setup_id IS NULL AND verifier IS NULL
            AND threshold IS NULL AND share_hashes IS NULL
            AND kms_ciphertext IS NULL AND kms_key_id IS NULL AND kms_annotations IS NULL)
        OR (mode = 'shamir' AND setup_id IS NOT NULL AND verifier IS NOT NULL
            AND threshold BETWEEN 2 AND 16 AND cardinality(share_hashes) BETWEEN threshold AND 16
            AND kms_ciphertext IS NULL AND kms_key_id IS NULL AND kms_annotations IS NULL)
        OR (mode = 'kms-v2' AND initialized AND setup_id IS NOT NULL AND verifier IS NOT NULL
            AND threshold IS NULL AND share_hashes IS NULL AND octet_length(kms_ciphertext) > 0
            AND kms_key_id <> '' AND kms_annotations IS NOT NULL)
    ),
    CHECK (mode IS DISTINCT FROM 'shamir' OR (threshold IS NOT NULL AND share_hashes IS NOT NULL)),
    CHECK (mode IS DISTINCT FROM 'kms-v2' OR (kms_ciphertext IS NOT NULL AND kms_key_id IS NOT NULL))
);
INSERT INTO system_state DEFAULT VALUES;

CREATE TABLE project_grants (
    project_id uuid NOT NULL REFERENCES projects (id),
    principal text NOT NULL CHECK (principal <> ''),
    role smallint NOT NULL CHECK (role BETWEEN 1 AND 3),
    PRIMARY KEY (project_id, principal)
);
CREATE INDEX project_grants_by_principal ON project_grants (principal, project_id);

CREATE TABLE audit_logs (
    recorded_at timestamptz NOT NULL,
    event_id uuid NOT NULL,
    project_id uuid,
    principal text NOT NULL,
    action text NOT NULL,
    secret_name text NOT NULL DEFAULT '',
    outcome text NOT NULL,
    event jsonb NOT NULL,
    PRIMARY KEY (recorded_at, event_id)
) PARTITION BY RANGE (recorded_at);
CREATE INDEX audit_logs_project_time ON audit_logs (project_id, recorded_at DESC, event_id DESC);

-- +goose StatementBegin
DO $$
DECLARE
    base_month date := date_trunc('month', timezone('UTC', now()))::date;
    start_day date;
    end_day date;
BEGIN
    FOR month_offset IN 0..12 LOOP
        start_day := (base_month + make_interval(months => month_offset))::date;
        end_day := (start_day + interval '1 month')::date;
        EXECUTE format('CREATE TABLE %I PARTITION OF audit_logs FOR VALUES FROM (%L) TO (%L)',
            'audit_logs_' || to_char(start_day, 'YYYYMM'), start_day || ' 00:00:00+00', end_day || ' 00:00:00+00');
    END LOOP;
END $$;
-- +goose StatementEnd
CREATE TABLE audit_logs_default PARTITION OF audit_logs DEFAULT;

-- +goose Down
DROP TABLE audit_logs;
DROP TABLE project_grants;
ALTER TABLE secrets DROP CONSTRAINT secrets_id_current_version_fkey;
DROP TABLE secret_versions, secrets, projects, system_state;
