-- ==============================================================================
-- TraceVault PostgreSQL Least-Privilege Role Initialization
-- ==============================================================================
-- Runs once on fresh container init. Reads ephemeral passwords from Docker
-- secrets mounted under /run/secrets/ so credentials never appear in SQL or Git.

DO $$
DECLARE
    migrator_pw text := btrim(pg_read_file('/run/secrets/migrator_password'), E' \r\n');
    app_pw text := btrim(pg_read_file('/run/secrets/app_password'), E' \r\n');
    readonly_pw text := btrim(pg_read_file('/run/secrets/readonly_password'), E' \r\n');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracevault_migrator') THEN
        EXECUTE format('CREATE ROLE tracevault_migrator LOGIN PASSWORD %L', migrator_pw);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracevault_app') THEN
        EXECUTE format('CREATE ROLE tracevault_app LOGIN PASSWORD %L', app_pw);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracevault_readonly') THEN
        EXECUTE format('CREATE ROLE tracevault_readonly LOGIN PASSWORD %L', readonly_pw);
    END IF;
END
$$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT ALL PRIVILEGES ON DATABASE tracevault TO tracevault_migrator;
GRANT ALL PRIVILEGES ON SCHEMA public TO tracevault_migrator;

GRANT CONNECT ON DATABASE tracevault TO tracevault_app;
GRANT USAGE ON SCHEMA public TO tracevault_app;

GRANT CONNECT ON DATABASE tracevault TO tracevault_readonly;
GRANT USAGE ON SCHEMA public TO tracevault_readonly;

ALTER DEFAULT PRIVILEGES FOR ROLE tracevault_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO tracevault_app;
ALTER DEFAULT PRIVILEGES FOR ROLE tracevault_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO tracevault_app;

ALTER DEFAULT PRIVILEGES FOR ROLE tracevault_migrator IN SCHEMA public
    GRANT SELECT ON TABLES TO tracevault_readonly;
