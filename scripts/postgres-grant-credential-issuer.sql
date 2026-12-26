-- Run as a trusted database administrator after Alembic migrations.
-- Connect directly to the intended database and supply its exact name.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-credential-issuer.sql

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
\set application_role sentinelx_credential_issuer
\ir postgres-normalize-application-acls.sql

-- Issuance inserts; rotation/revocation update only through the lifecycle trigger.
-- The credential identifier is text, so this role needs no sequence privileges.
GRANT SELECT, INSERT ON TABLE public.producer_credentials TO sentinelx_credential_issuer;
GRANT UPDATE (revoked_at) ON TABLE public.producer_credentials TO sentinelx_credential_issuer;

\ir postgres-assert-application-acls.sql
