-- Run as a trusted database administrator after Alembic migrations.
-- Connect directly to the intended database and supply its exact name.
-- Example: psql "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-policy-admin.sql

\set ON_ERROR_STOP on
\if :{?database_name}
\else
  \echo 'ERROR: supply the target database with -v database_name=<database>'
  \quit 3
\endif

SELECT current_database() = :'database_name' AS sentinelx_target_database_matches \gset
\if :sentinelx_target_database_matches
\else
  \echo 'ERROR: connected database does not match database_name; no grants changed'
  \quit 3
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
