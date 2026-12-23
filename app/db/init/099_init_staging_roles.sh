#!/bin/sh
set -eu

: "${MIGRATION_APP_PASSWORD:?MIGRATION_APP_PASSWORD environment variable must be set}"

psql -v ON_ERROR_STOP=1 \
     -U "${POSTGRES_USER}" \
     -d "${POSTGRES_DB}" \
     -v app_password="${MIGRATION_APP_PASSWORD}" <<'EOSQL'
SELECT CASE
    WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'migration_app')
    THEN format('ALTER ROLE migration_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'app_password')
    ELSE format('CREATE ROLE migration_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'app_password')
END \gexec

GRANT USAGE ON SCHEMA public TO migration_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO migration_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO migration_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO migration_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO migration_app;

REVOKE ALL ON TABLE public.audit_logs FROM PUBLIC, migration_app;
GRANT SELECT, INSERT ON TABLE public.audit_logs TO migration_app;
GRANT USAGE, SELECT ON SEQUENCE public.audit_logs_id_seq TO migration_app;
EOSQL
