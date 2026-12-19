-- Run as a trusted database administrator after Alembic migrations.
-- Connect directly to the intended database and supply its exact name.
-- Example: psql "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-credential-issuer.sql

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
\set application_role sentinelx_credential_issuer
\ir postgres-normalize-application-acls.sql

-- Issuance inserts; rotation/revocation update only through the lifecycle trigger.
-- The credential identifier is text, so this role needs no sequence privileges.
GRANT SELECT, INSERT ON TABLE public.producer_credentials TO sentinelx_credential_issuer;
GRANT UPDATE (revoked_at) ON TABLE public.producer_credentials TO sentinelx_credential_issuer;
