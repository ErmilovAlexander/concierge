-- +goose Up
CREATE TABLE audit_outbox (
    id uuid PRIMARY KEY,
    destination text NOT NULL,
    event jsonb NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    visible_at timestamptz NOT NULL DEFAULT now(),
    claim uuid
);
CREATE INDEX audit_outbox_pending ON audit_outbox (destination, visible_at, id);

-- +goose Down
DROP TABLE audit_outbox;
