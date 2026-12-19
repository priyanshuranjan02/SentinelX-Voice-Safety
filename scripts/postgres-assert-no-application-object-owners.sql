-- Read-only fail-closed guard shared by bootstrap and grant scripts.
-- Application principals must never own objects whose ACLs they can bypass.
\set ON_ERROR_STOP on
DO $$
DECLARE
    application_roles text[] := ARRAY[
        'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
        'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
    ];
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f', 'i', 'I')
          AND pg_get_userbyid(c.relowner) = ANY(application_roles)
    ) THEN
        RAISE EXCEPTION 'an application role owns a public relation; use the reviewed ownership transition';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND pg_get_userbyid(p.proowner) = ANY(application_roles)
    ) THEN
        RAISE EXCEPTION 'an application role owns a public routine; review ownership manually';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public'
          AND t.typtype IN ('c', 'd', 'e', 'r', 'm', 'b', 'p')
          AND pg_get_userbyid(t.typowner) = ANY(application_roles)
    ) THEN
        RAISE EXCEPTION 'an application role owns a public type; review ownership manually';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_namespace n
        WHERE n.nspname = 'public'
          AND pg_get_userbyid(n.nspowner) = ANY(application_roles)
    ) OR EXISTS (
        SELECT 1 FROM pg_database d
        WHERE d.datname = current_database()
          AND pg_get_userbyid(d.datdba) = ANY(application_roles)
    ) THEN
        RAISE EXCEPTION 'an application role owns the public schema or database';
    END IF;
END $$;
