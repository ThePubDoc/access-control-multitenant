-- Role creation for the two-role RLS model (D-13, PITFALLS 2).
--
-- Mounted into the Postgres container at /docker-entrypoint-initdb.d/ so it
-- runs ONCE at first cluster init, BEFORE any migration. Role creation lives
-- here (not in a goose migration) because:
--   * roles are cluster-global, not per-database (Pitfall 2);
--   * CREATE ROLE does not compose inside goose's transactional migrations.
--
-- migrations_user : table OWNER. Runs all schema/DDL at boot. Never used at runtime.
-- app_user        : NON-OWNER runtime role. No BYPASSRLS, no SUPERUSER, no CREATEROLE.
--                   FORCE ROW LEVEL SECURITY on every tenant table means even the
--                   owner is filtered, but app_user is the runtime enforcement point.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'migrations_user') THEN
        CREATE ROLE migrations_user LOGIN PASSWORD 'migrations_pw'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_user') THEN
        CREATE ROLE app_user LOGIN PASSWORD 'app_pw'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END
$$;

-- migrations_user owns the schema and the objects it creates.
GRANT ALL ON SCHEMA public TO migrations_user;

-- app_user may use the schema but creates nothing in it.
GRANT USAGE ON SCHEMA public TO app_user;
