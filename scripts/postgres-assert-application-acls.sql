-- Read-only postcondition. The including grant script sets application_role.
\set ON_ERROR_STOP on
\if :{?application_role}
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'application_role is required'; END $guard$;
\endif
\ir postgres-expected-application-acls.sql
SELECT set_config('sentinelx.expected_acl', :'sentinelx_expected_acl', true);
SELECT set_config('sentinelx.acl_target_role', :'application_role', true);

DO $$
DECLARE
    target_role text := current_setting('sentinelx.acl_target_role');
    expected jsonb := current_setting('sentinelx.expected_acl')::jsonb;
    obj record;
    col record;
    priv text;
    wanted boolean;
    table_wanted boolean;
    table_privileges text[] := ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'];
BEGIN
    IF target_role NOT IN ('sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
                           'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner') THEN
        RAISE EXCEPTION 'unsupported ACL target';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = target_role AND rolcanlogin
          AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
          AND NOT rolinherit AND NOT rolreplication AND NOT rolbypassrls
    ) THEN
        RAISE EXCEPTION 'unsafe or missing role %', target_role;
    END IF;
    -- The catalog loops below cannot detect absent manifest targets.
    IF EXISTS (
        SELECT 1 FROM jsonb_to_recordset(expected)
          AS e(role_name text, object_kind text, object_name text, privilege text, column_name text)
        LEFT JOIN pg_class c ON c.relnamespace = 'public'::regnamespace
          AND c.relname = e.object_name
          AND ((e.object_kind = 'sequence' AND c.relkind = 'S')
               OR (e.object_kind = 'table' AND c.relkind IN ('r', 'p')))
        WHERE e.role_name = target_role AND (c.oid IS NULL OR
            (e.column_name <> '' AND NOT EXISTS (
                SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid
                  AND a.attnum > 0 AND NOT a.attisdropped AND a.attname = e.column_name
            )))
    ) THEN
        RAISE EXCEPTION 'missing expected ACL target for %', target_role;
    END IF;
    IF current_setting('server_version_num')::integer >= 170000 THEN
        table_privileges := array_append(table_privileges, 'MAINTAIN');
    END IF;
    FOR obj IN
        SELECT c.oid, c.relname, c.relkind
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S')
    LOOP
        IF obj.relkind = 'S' THEN
            FOREACH priv IN ARRAY ARRAY['USAGE', 'SELECT', 'UPDATE'] LOOP
                SELECT EXISTS (
                    SELECT 1 FROM jsonb_to_recordset(expected)
                      AS e(role_name text, object_kind text, object_name text, privilege text, column_name text)
                    WHERE e.role_name = target_role AND e.object_kind = 'sequence'
                      AND e.object_name = obj.relname AND e.privilege = priv
                ) INTO wanted;
                IF has_sequence_privilege(target_role, obj.oid, priv) IS DISTINCT FROM wanted
                   OR has_sequence_privilege(target_role, obj.oid, priv || ' WITH GRANT OPTION') THEN
                    RAISE EXCEPTION 'unexpected sequence privilege: % on % for %', priv, obj.relname, target_role;
                END IF;
            END LOOP;
        ELSE
            FOREACH priv IN ARRAY table_privileges LOOP
                SELECT EXISTS (
                    SELECT 1 FROM jsonb_to_recordset(expected)
                      AS e(role_name text, object_kind text, object_name text, privilege text, column_name text)
                    WHERE e.role_name = target_role AND e.object_kind = 'table'
                      AND e.object_name = obj.relname AND e.privilege = priv AND e.column_name = ''
                ) INTO table_wanted;
                IF has_table_privilege(target_role, obj.oid, priv) IS DISTINCT FROM table_wanted
                   OR has_table_privilege(target_role, obj.oid, priv || ' WITH GRANT OPTION') THEN
                    RAISE EXCEPTION 'unexpected table privilege: % on % for %', priv, obj.relname, target_role;
                END IF;
                IF priv IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') THEN
                    FOR col IN SELECT attnum, attname FROM pg_attribute
                        WHERE attrelid = obj.oid AND attnum > 0 AND NOT attisdropped
                    LOOP
                        SELECT table_wanted OR EXISTS (
                            SELECT 1 FROM jsonb_to_recordset(expected)
                              AS e(role_name text, object_kind text, object_name text, privilege text, column_name text)
                            WHERE e.role_name = target_role AND e.object_kind = 'table'
                              AND e.object_name = obj.relname AND e.privilege = priv
                              AND e.column_name = col.attname
                        ) INTO wanted;
                        IF has_column_privilege(target_role, obj.oid, col.attnum, priv) IS DISTINCT FROM wanted
                           OR has_column_privilege(target_role, obj.oid, col.attnum, priv || ' WITH GRANT OPTION') THEN
                            RAISE EXCEPTION 'unexpected column privilege: % on %.% for %',
                                priv, obj.relname, col.attname, target_role;
                        END IF;
                    END LOOP;
                END IF;
            END LOOP;
        END IF;
    END LOOP;
    FOR obj IN SELECT p.oid, p.proname FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
    LOOP
        IF has_function_privilege(target_role, obj.oid, 'EXECUTE')
           OR has_function_privilege(target_role, obj.oid, 'EXECUTE WITH GRANT OPTION') THEN
            RAISE EXCEPTION 'unexpected routine privilege on % for %', obj.proname, target_role;
        END IF;
    END LOOP;
    FOREACH priv IN ARRAY ARRAY['USAGE', 'CREATE'] LOOP
        IF has_schema_privilege(target_role, 'public', priv) IS DISTINCT FROM (priv = 'USAGE')
           OR has_schema_privilege(target_role, 'public', priv || ' WITH GRANT OPTION') THEN
            RAISE EXCEPTION 'unexpected schema privilege % for %', priv, target_role;
        END IF;
    END LOOP;
    FOREACH priv IN ARRAY ARRAY['CONNECT', 'CREATE', 'TEMPORARY'] LOOP
        IF has_database_privilege(target_role, current_database(), priv) IS DISTINCT FROM (priv = 'CONNECT')
           OR has_database_privilege(target_role, current_database(), priv || ' WITH GRANT OPTION') THEN
            RAISE EXCEPTION 'unexpected database privilege % for %', priv, target_role;
        END IF;
    END LOOP;

    -- PUBLIC must not provide access to managed relations, columns or routines.
    IF EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL unnest(c.relacl) item
        CROSS JOIN LATERAL aclexplode(ARRAY[item]) acl
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S') AND acl.grantee = 0
    ) OR EXISTS (
        SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL unnest(a.attacl) item
        CROSS JOIN LATERAL aclexplode(ARRAY[item]) acl
        WHERE n.nspname = 'public' AND a.attnum > 0 AND NOT a.attisdropped AND acl.grantee = 0
    ) OR EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN LATERAL unnest(COALESCE(p.proacl, acldefault('f', p.proowner))) item
        CROSS JOIN LATERAL aclexplode(ARRAY[item]) acl
        WHERE n.nspname = 'public' AND acl.grantee = 0
    ) THEN
        RAISE EXCEPTION 'unexpected PUBLIC object privileges';
    END IF;

    -- Global defaults replace built-in defaults; schema defaults add to them.
    -- Check both scopes without changing defaults belonging to other creators.
    IF EXISTS (
        SELECT 1 FROM pg_roles r
        CROSS JOIN (VALUES ('r'::"char", 'r'::"char"), ('S'::"char", 's'::"char"),
                           ('f'::"char", 'f'::"char"), ('T'::"char", 'T'::"char"),
                           ('n'::"char", 'n'::"char")) kinds(default_kind, acl_kind)
        CROSS JOIN LATERAL (
            SELECT COALESCE(
                (SELECT d.defaclacl FROM pg_default_acl d WHERE d.defaclrole = r.oid
                 AND d.defaclnamespace = 0 AND d.defaclobjtype = kinds.default_kind),
                acldefault(kinds.acl_kind, r.oid)
            ) AS acl
            UNION ALL
            SELECT d.defaclacl FROM pg_default_acl d
            WHERE d.defaclrole = r.oid AND d.defaclnamespace = 'public'::regnamespace
              AND d.defaclobjtype = kinds.default_kind
        ) defaults
        CROSS JOIN LATERAL unnest(defaults.acl) item
        CROSS JOIN LATERAL aclexplode(ARRAY[item]) acl
        WHERE r.rolname = 'sentinelx_migrator'
          AND (acl.grantee = 0 OR acl.grantee IN (
              SELECT oid FROM pg_roles WHERE rolname IN (
                  'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
                  'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
              )
          ))
    ) THEN
        RAISE EXCEPTION 'unexpected migrator default ACL for application roles or PUBLIC';
    END IF;
END $$;
