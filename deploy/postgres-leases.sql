-- Install in the dedicated PostgreSQL database as its administrator.
-- Provision a login named concierge_lease before running this file.
BEGIN;
CREATE SCHEMA concierge_leases;
REVOKE ALL ON SCHEMA concierge_leases FROM PUBLIC;
GRANT USAGE ON SCHEMA concierge_leases TO concierge_lease;

CREATE TABLE concierge_leases.leases (
    id uuid PRIMARY KEY,
    project uuid NOT NULL,
    holder text NOT NULL,
    login name NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    max_expires_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false
);
CREATE INDEX ON concierge_leases.leases (expires_at);

CREATE FUNCTION concierge_leases.issue(lease_id uuid, project_id uuid, principal text, new_password text, ttl integer)
RETURNS TABLE (username text, expiry timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    login_name text := 'cnsl_' || replace(lease_id::text, '-', '');
    issued timestamptz := clock_timestamp();
BEGIN
    IF ttl NOT BETWEEN 5 AND 900 OR new_password !~ '^[A-Za-z0-9_-]{43}$' THEN
        RAISE EXCEPTION 'invalid lease parameters';
    END IF;
    PERFORM pg_advisory_xact_lock(1532202931);
    IF (SELECT count(*) FROM concierge_leases.leases) >= 128 OR
       (SELECT count(*) FROM concierge_leases.leases l WHERE l.project=project_id) >= 16 THEN
        RAISE EXCEPTION 'lease limit reached' USING ERRCODE='53400';
    END IF;
    expiry := issued + make_interval(secs => ttl);
    EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L VALID UNTIL %L CONNECTION LIMIT 4 IN ROLE concierge_reader',
        login_name, new_password, expiry);
    INSERT INTO concierge_leases.leases VALUES (lease_id, project_id, principal, login_name, expiry, issued + interval '1 hour');
    username := login_name;
    RETURN NEXT;
END
$$;

CREATE FUNCTION concierge_leases.renew(lease_id uuid, project_id uuid, principal text, ttl integer)
RETURNS timestamptz
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    entry concierge_leases.leases%ROWTYPE;
    expiry timestamptz;
    current_time_at_db timestamptz;
BEGIN
    IF ttl NOT BETWEEN 5 AND 900 THEN
        RAISE EXCEPTION 'invalid lease duration';
    END IF;
    SELECT * INTO entry FROM concierge_leases.leases l
      WHERE l.id=lease_id AND l.project=project_id AND l.holder=principal AND NOT l.revoked FOR UPDATE;
    current_time_at_db := clock_timestamp();
    IF NOT FOUND OR entry.expires_at <= current_time_at_db THEN RETURN NULL; END IF;
    expiry := least(greatest(entry.expires_at, current_time_at_db + make_interval(secs => ttl)), entry.max_expires_at);
    EXECUTE format('ALTER ROLE %I VALID UNTIL %L', entry.login, expiry);
    UPDATE concierge_leases.leases SET expires_at=expiry WHERE id=lease_id;
    RETURN expiry;
END
$$;

CREATE FUNCTION concierge_leases.revoke(lease_id uuid, project_id uuid, principal text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    entry concierge_leases.leases%ROWTYPE;
BEGIN
    SELECT * INTO entry FROM concierge_leases.leases l
      WHERE l.id=lease_id AND l.project=project_id AND l.holder=principal FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF NOT entry.revoked THEN
        EXECUTE format('ALTER ROLE %I NOLOGIN PASSWORD NULL', entry.login);
        UPDATE concierge_leases.leases SET revoked=true WHERE id=lease_id;
    END IF;
    RETURN true;
END
$$;

CREATE FUNCTION concierge_leases.sweep() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    entry concierge_leases.leases%ROWTYPE;
    collected integer := 0;
BEGIN
    FOR entry IN SELECT * FROM concierge_leases.leases
      WHERE revoked OR expires_at <= clock_timestamp()
      ORDER BY expires_at LIMIT 32 FOR UPDATE SKIP LOCKED LOOP
        PERFORM pg_terminate_backend(pid, 1000) FROM pg_stat_activity WHERE usename=entry.login;
        PERFORM pg_stat_clear_snapshot();
        IF NOT EXISTS (SELECT FROM pg_stat_activity WHERE usename=entry.login AND pid > 0) THEN
            EXECUTE format('DROP ROLE IF EXISTS %I', entry.login);
            DELETE FROM concierge_leases.leases WHERE id=entry.id;
            collected := collected + 1;
        END IF;
    END LOOP;
    RETURN collected;
END
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA concierge_leases FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA concierge_leases TO concierge_lease;
COMMIT;
