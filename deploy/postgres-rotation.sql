\set ON_ERROR_STOP on
\getenv rotator_password ROTATOR_PASSWORD
BEGIN;
CREATE ROLE concierge_rotation LOGIN PASSWORD :'rotator_password';
CREATE ROLE concierge_reader NOLOGIN;
CREATE ROLE concierge_app_a NOLOGIN IN ROLE concierge_reader;
CREATE ROLE concierge_app_b NOLOGIN IN ROLE concierge_reader;

CREATE TABLE public.rotation_probe (id integer PRIMARY KEY, value integer NOT NULL);
INSERT INTO public.rotation_probe VALUES (1, 1);
GRANT SELECT ON public.rotation_probe TO concierge_reader;

CREATE SCHEMA rotation;
REVOKE ALL ON SCHEMA rotation FROM PUBLIC;
GRANT USAGE ON SCHEMA rotation TO concierge_rotation;

CREATE FUNCTION rotation.stage(role_name text, new_password text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF role_name NOT IN ('concierge_app_a', 'concierge_app_b') OR
       new_password !~ '^[A-Za-z0-9_-]{43}$' THEN
        RAISE EXCEPTION 'invalid credential slot';
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = role_name AND rolcanlogin) THEN
        RAISE EXCEPTION 'role is already active';
    END IF;
    EXECUTE format('ALTER ROLE %I LOGIN PASSWORD %L', role_name, new_password);
END
$$;

CREATE FUNCTION rotation.retire(previous_role text, retained_role text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF previous_role NOT IN ('concierge_app_a', 'concierge_app_b') OR
       retained_role NOT IN ('concierge_app_a', 'concierge_app_b') OR previous_role = retained_role OR
       NOT EXISTS (SELECT FROM pg_roles WHERE rolname = retained_role AND rolcanlogin) THEN
        RAISE EXCEPTION 'invalid credential transition';
    END IF;
    IF EXISTS (SELECT FROM pg_stat_activity WHERE usename = previous_role) THEN
        RAISE EXCEPTION 'old connections have not drained';
    END IF;
    EXECUTE format('ALTER ROLE %I NOLOGIN PASSWORD NULL', previous_role);
END
$$;

REVOKE ALL ON FUNCTION rotation.stage(text, text), rotation.retire(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION rotation.stage(text, text), rotation.retire(text, text) TO concierge_rotation;
COMMIT;
