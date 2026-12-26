-- Normalize direct and PUBLIC ACLs before a grant script applies its allowlist.
-- The target role must be selected by the including psql script.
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
\if :{?application_role}
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'application_role must be set by the including grant script'; END $guard$;
\endif

\ir postgres-assert-no-application-role-memberships.sql
\ir postgres-assert-migrator-integrity-ownership.sql
\ir postgres-assert-no-application-object-owners.sql
\ir postgres-assert-supported-acl-scope.sql
\ir postgres-assert-supported-ownership.sql
\ir postgres-assert-supported-creator-acls.sql

SELECT set_config('sentinelx.acl_target_role', :'application_role', false);
DO $$
DECLARE
    target_role text := current_setting('sentinelx.acl_target_role', true);
    relation record;
    routine record;
    columns_sql text;
BEGIN
    -- Set via a separate parameterized setting because psql variables do not
    -- interpolate inside dollar-quoted PL/pgSQL blocks.
    IF target_role IS NULL OR target_role NOT IN (
        'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
        'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
    ) THEN
        RAISE EXCEPTION 'application ACL target is not an approved application role';
    END IF;

    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %I', target_role);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM %I', target_role);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM %I', target_role);
    EXECUTE format('REVOKE ALL PRIVILEGES ON ALL PROCEDURES IN SCHEMA public FROM %I', target_role);
    -- Rebuild these ACLs too, removing stale grant options while retaining
    -- only the schema/database access needed by each application role.
    EXECUTE format('REVOKE ALL PRIVILEGES ON SCHEMA public FROM %I', target_role);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', target_role);
    EXECUTE format('REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I', current_database(), target_role);
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), target_role);

    -- ALL TABLES does not revoke independently stored column ACLs.
    FOR relation IN
        SELECT c.oid, format('%I.%I', n.nspname, c.relname) AS qualified_name
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    LOOP
        SELECT string_agg(format('%I', a.attname), ', ' ORDER BY a.attnum)
        INTO columns_sql
        FROM pg_attribute a
        WHERE a.attrelid = relation.oid AND a.attnum > 0 AND NOT a.attisdropped;
        IF columns_sql IS NOT NULL THEN
            EXECUTE format(
                'REVOKE ALL PRIVILEGES (%s) ON TABLE %s FROM %I',
                columns_sql, relation.qualified_name, target_role
            );
            EXECUTE format(
                'REVOKE ALL PRIVILEGES (%s) ON TABLE %s FROM PUBLIC',
                columns_sql, relation.qualified_name
            );
        END IF;
        EXECUTE format('REVOKE ALL PRIVILEGES ON TABLE %s FROM PUBLIC', relation.qualified_name);
    END LOOP;

    EXECUTE 'REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC';
    EXECUTE 'REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC';
    EXECUTE 'REVOKE ALL PRIVILEGES ON ALL PROCEDURES IN SCHEMA public FROM PUBLIC';
    EXECUTE 'REVOKE CREATE ON SCHEMA public FROM PUBLIC';
    EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());

    FOR routine IN
        SELECT p.oid, n.nspname, p.proname, p.prokind,
               pg_get_function_identity_arguments(p.oid) AS identity_arguments
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
    LOOP
        IF routine.prokind = 'p' THEN
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON PROCEDURE %I.%I(%s) FROM PUBLIC',
                routine.nspname, routine.proname, routine.identity_arguments
            );
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON PROCEDURE %I.%I(%s) FROM %I',
                routine.nspname, routine.proname, routine.identity_arguments, target_role
            );
        ELSE
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %I.%I(%s) FROM PUBLIC',
                routine.nspname, routine.proname, routine.identity_arguments
            );
            EXECUTE format(
                'REVOKE ALL PRIVILEGES ON FUNCTION %I.%I(%s) FROM %I',
                routine.nspname, routine.proname, routine.identity_arguments, target_role
            );
        END IF;
    END LOOP;
END $$;

-- Clear all migrator-created defaults that could become effective for this
-- role or PUBLIC. Other grantors and unrelated roles are not modified.
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator
  REVOKE ALL PRIVILEGES ON TABLES FROM :"application_role", PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public
  REVOKE ALL PRIVILEGES ON TABLES FROM :"application_role", PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator
  REVOKE ALL PRIVILEGES ON SEQUENCES FROM :"application_role", PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public
  REVOKE ALL PRIVILEGES ON SEQUENCES FROM :"application_role", PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator
  REVOKE EXECUTE ON FUNCTIONS FROM :"application_role", PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM :"application_role", PUBLIC;

-- Schema defaults are global only; type defaults may also be schema-specific.
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator REVOKE ALL PRIVILEGES ON TYPES FROM :"application_role", PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public REVOKE ALL PRIVILEGES ON TYPES FROM :"application_role", PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator REVOKE ALL PRIVILEGES ON SCHEMAS FROM :"application_role", PUBLIC;
