-- Run as a trusted database administrator after Alembic migrations.
-- Connect directly to the intended database and supply its exact name.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-policy-admin.sql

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
\set application_role sentinelx_policy_admin
\ir postgres-normalize-application-acls.sql

-- Policy identities are created once; version rows support draft and lifecycle updates.
-- No DELETE or sequence privileges are required by the registry service.
GRANT SELECT, INSERT ON TABLE public.policy_identities TO sentinelx_policy_admin;
GRANT SELECT, INSERT ON TABLE public.policy_versions TO sentinelx_policy_admin;
-- Remove any table-level UPDATE left by an earlier grant-script revision before
-- applying the narrower lifecycle-only column privileges below.
REVOKE UPDATE ON TABLE public.policy_versions FROM sentinelx_policy_admin;
REVOKE UPDATE (status, approved_by, approved_at, approval_reference, effective_at, updated_at)
  ON TABLE public.policy_versions FROM sentinelx_policy_admin;
GRANT UPDATE (status, approved_by, approved_at, approval_reference, effective_at, updated_at)
  ON TABLE public.policy_versions TO sentinelx_policy_admin;

\ir postgres-assert-application-acls.sql
