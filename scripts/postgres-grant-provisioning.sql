-- Run as a trusted database administrator after Alembic migrations.
-- Connect directly to the intended database and supply the matching name.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-provisioning.sql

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
\set application_role sentinelx_provisioner
\ir postgres-normalize-application-acls.sql

-- The trusted provisioning CLI reads/inserts identities; membership and role
-- rows additionally need updates for soft revocation. Audit events are insert-only.
GRANT SELECT, INSERT ON TABLE public.operator_identities TO sentinelx_provisioner;
GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_operator_memberships TO sentinelx_provisioner;
GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_operator_role_grants TO sentinelx_provisioner;
GRANT INSERT ON TABLE public.operator_access_events TO sentinelx_provisioner;
GRANT USAGE ON SEQUENCE
  public.tenant_operator_role_grants_id_seq,
  public.operator_access_events_id_seq
TO sentinelx_provisioner;

\ir postgres-assert-application-acls.sql
