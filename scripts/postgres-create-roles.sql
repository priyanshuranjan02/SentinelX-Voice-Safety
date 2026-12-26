-- Bootstrap roles for one explicitly selected database. Run with psql connected
-- directly to that database; the identifier is supplied as a psql variable,
-- not interpolated by a shell.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-create-roles.sql
-- A missing target fails at connection time. The guard below rejects a URL/name
-- mismatch before making any role or grant changes.

\set ON_ERROR_STOP on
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

-- Validate scope, creator defaults, and existing ownership before bootstrap
-- changes. Legacy installations must use the explicit reviewed transition first.
\ir postgres-assert-supported-acl-scope.sql
\ir postgres-assert-supported-creator-acls.sql
\ir postgres-assert-supported-ownership.sql

-- Run all read-only guards before this bootstrap performs any role or ACL changes.
\ir postgres-assert-no-application-role-memberships.sql
\ir postgres-reject-application-integrity-owners.sql

DO $$
DECLARE role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY[
        'sentinelx_migrator', 'sentinelx_runtime', 'sentinelx_api', 'sentinelx_provisioner',
        'sentinelx_credential_issuer', 'sentinelx_policy_admin', 'sentinelx_risk_admin'
    ] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format(
                'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS',
                role_name
            );
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_roles
            WHERE rolname = role_name
              AND (NOT rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
                   OR rolinherit OR rolreplication OR rolbypassrls)
        ) THEN
            RAISE EXCEPTION 'existing role % has unsafe attributes; review it manually', role_name;
        END IF;
        IF EXISTS (
            SELECT 1 FROM pg_auth_members
            WHERE roleid = (SELECT oid FROM pg_roles WHERE rolname = role_name)
               OR member = (SELECT oid FROM pg_roles WHERE rolname = role_name)
        ) THEN
            RAISE EXCEPTION 'existing role % participates in role memberships; review them manually', role_name;
        END IF;
    END LOOP;
END $$;

-- PUBLIC database TEMP and schema CREATE are effective application privileges.
-- Remove those paths and any direct app-role creation grants while preserving
-- CONNECT and schema USAGE.
REVOKE CREATE, TEMPORARY ON DATABASE :"database_name" FROM PUBLIC,
  sentinelx_api, sentinelx_runtime, sentinelx_provisioner,
  sentinelx_credential_issuer, sentinelx_policy_admin, sentinelx_risk_admin;
REVOKE CREATE ON SCHEMA public FROM PUBLIC,
  sentinelx_api, sentinelx_runtime, sentinelx_provisioner,
  sentinelx_credential_issuer, sentinelx_policy_admin, sentinelx_risk_admin;
\ir postgres-assert-no-application-object-owners.sql

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_roles r
        WHERE r.rolname IN ('sentinelx_api', 'sentinelx_runtime', 'sentinelx_provisioner',
                            'sentinelx_credential_issuer', 'sentinelx_policy_admin', 'sentinelx_risk_admin')
          AND (has_schema_privilege(r.rolname, 'public', 'CREATE')
               OR has_database_privilege(r.rolname, current_database(), 'CREATE')
               OR has_database_privilege(r.rolname, current_database(), 'TEMP'))
    ) THEN
        RAISE EXCEPTION 'an application role retains effective schema/database creation privileges';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f', 'i', 'I')
          AND c.relowner IN (
              SELECT oid FROM pg_roles WHERE rolname IN ('sentinelx_api', 'sentinelx_runtime')
          )
    ) THEN
        RAISE EXCEPTION 'an application role owns a public relation; review the explicit ownership transition';
    END IF;
END $$;

GRANT CONNECT ON DATABASE :"database_name" TO
  sentinelx_migrator, sentinelx_runtime, sentinelx_api, sentinelx_provisioner,
  sentinelx_credential_issuer, sentinelx_policy_admin, sentinelx_risk_admin;
GRANT USAGE, CREATE ON SCHEMA public TO sentinelx_migrator;
GRANT USAGE ON SCHEMA public TO
  sentinelx_runtime, sentinelx_api, sentinelx_provisioner,
  sentinelx_credential_issuer, sentinelx_policy_admin, sentinelx_risk_admin;

-- New roles have no password until an operator sets each one interactively via
-- psql's hidden \password prompt or the approved secret-management workflow.
-- Do not pass passwords on the command line or place them in this file.

-- Future grants stay explicit for all six application roles. Other creators'
-- default ACLs are left untouched.
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator
  REVOKE ALL PRIVILEGES ON TABLES FROM sentinelx_api, sentinelx_runtime,
  sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin,
  sentinelx_risk_admin, PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public
  REVOKE ALL PRIVILEGES ON TABLES FROM sentinelx_api, sentinelx_runtime,
  sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin,
  sentinelx_risk_admin, PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator
  REVOKE ALL PRIVILEGES ON SEQUENCES FROM sentinelx_api, sentinelx_runtime,
  sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin,
  sentinelx_risk_admin, PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public
  REVOKE ALL PRIVILEGES ON SEQUENCES FROM sentinelx_api, sentinelx_runtime,
  sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin,
  sentinelx_risk_admin, PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator
  REVOKE EXECUTE ON FUNCTIONS FROM sentinelx_api, sentinelx_runtime,
  sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin,
  sentinelx_risk_admin, PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM sentinelx_api, sentinelx_runtime,
  sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin,
  sentinelx_risk_admin, PUBLIC;

-- Types and schemas have separate default ACLs. Schemas cannot use IN SCHEMA.
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator REVOKE ALL PRIVILEGES ON TYPES FROM sentinelx_api, sentinelx_runtime, sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin, sentinelx_risk_admin, PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public REVOKE ALL PRIVILEGES ON TYPES FROM sentinelx_api, sentinelx_runtime, sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin, sentinelx_risk_admin, PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator REVOKE ALL PRIVILEGES ON SCHEMAS FROM sentinelx_api, sentinelx_runtime, sentinelx_provisioner, sentinelx_credential_issuer, sentinelx_policy_admin, sentinelx_risk_admin, PUBLIC;
