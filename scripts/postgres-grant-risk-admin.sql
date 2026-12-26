-- Run as a trusted database administrator after Alembic migrations.
-- Connect directly to the intended database and supply its exact name.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-risk-admin.sql

\set ON_ERROR_STOP on
-- Require psql --single-transaction (or an explicit caller transaction).
SAVEPOINT sentinelx_acl_atomic;
RELEASE SAVEPOINT sentinelx_acl_atomic;
\if :{?database_name}
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'supply the target database with -v database_name=<database>'; END $guard$;
\endif

SELECT current_database() = :'database_name' AS sentinelx_target_database_matches \gset
\if :sentinelx_target_database_matches
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'connected database does not match database_name'; END $guard$;
\endif

\ir postgres-assert-no-application-role-memberships.sql
\ir postgres-assert-migrator-integrity-ownership.sql
\ir postgres-assert-no-application-object-owners.sql
\set application_role sentinelx_risk_admin
\ir postgres-normalize-application-acls.sql

-- Model definitions and lifecycle events are append-only; the service inserts
-- definitions/events and reads history to validate transitions.
GRANT SELECT, INSERT ON TABLE public.risk_model_versions TO sentinelx_risk_admin;
GRANT SELECT, INSERT ON TABLE public.risk_model_approval_events TO sentinelx_risk_admin;
GRANT USAGE ON SEQUENCE public.risk_model_approval_events_id_seq TO sentinelx_risk_admin;

\ir postgres-assert-application-acls.sql
