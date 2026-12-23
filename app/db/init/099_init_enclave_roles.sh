#!/bin/sh
set -eu

: "${ENCLAVE_APP_PASSWORD:?ENCLAVE_APP_PASSWORD environment variable must be set}"

psql -v ON_ERROR_STOP=1 \
     -U "${POSTGRES_USER}" \
     -d "${POSTGRES_DB}" \
     -v app_password="${ENCLAVE_APP_PASSWORD}" <<'EOSQL'
SELECT CASE
    WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'enclave_app')
    THEN format('ALTER ROLE enclave_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'app_password')
    ELSE format('CREATE ROLE enclave_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE', :'app_password')
END \gexec

GRANT USAGE ON SCHEMA public TO enclave_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO enclave_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO enclave_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO enclave_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO enclave_app;

REVOKE ALL ON TABLE public.audit_logs FROM PUBLIC, enclave_app;
GRANT SELECT, INSERT ON TABLE public.audit_logs TO enclave_app;
GRANT USAGE, SELECT ON SEQUENCE public.audit_logs_id_seq TO enclave_app;
EOSQL
