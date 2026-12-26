-- Read-only role/ACL inventory. Run as an administrator connected to the
-- intended database, for example:
-- psql "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-check-role-security.sql
-- Guards raise exceptions on invalid input. The inventory never changes role/ACL state.

\set ON_ERROR_STOP on
\if :{?database_name}
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'supply the target database with -v database_name=<database>'; END $guard$;
\endif

SELECT current_database() = :'database_name' AS sentinelx_target_database_matches \gset
\if :sentinelx_target_database_matches
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'connected database does not match database_name'; END $guard$;
\endif

\echo 'Role attributes, memberships, and effective CREATE/TEMP privileges'
SELECT r.rolname, r.rolcanlogin, r.rolsuper, r.rolcreatedb, r.rolcreaterole,
       r.rolinherit, r.rolreplication, r.rolbypassrls,
       has_schema_privilege(r.rolname, 'public', 'CREATE') AS public_schema_create,
       has_database_privilege(r.rolname, current_database(), 'CREATE') AS database_create,
       has_database_privilege(r.rolname, current_database(), 'TEMP') AS database_temp,
       EXISTS (SELECT 1 FROM pg_auth_members m
               WHERE m.member = r.oid OR m.roleid = r.oid) AS has_memberships
FROM pg_roles r
WHERE r.rolname IN (
  'sentinelx_api', 'sentinelx_runtime', 'sentinelx_migrator',
  'sentinelx_provisioner', 'sentinelx_credential_issuer',
  'sentinelx_policy_admin', 'sentinelx_risk_admin'
)
ORDER BY r.rolname;

\echo 'Application-role membership paths: any direct or transitive path is unauthorized (NOINHERIT does not block SET ROLE)'
WITH RECURSIVE application_membership_paths(application_role, root_oid, reachable_oid) AS (
  SELECT r.rolname, r.oid, r.oid
  FROM pg_roles r
  WHERE r.rolname IN (
    'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
    'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
  )
  UNION
  SELECT paths.application_role, paths.root_oid,
         CASE WHEN membership.member = paths.reachable_oid
              THEN membership.roleid ELSE membership.member END
  FROM application_membership_paths paths
  JOIN pg_auth_members membership
    ON membership.member = paths.reachable_oid
    OR membership.roleid = paths.reachable_oid
)
SELECT application_role,
       bool_or(reachable_oid <> root_oid) AS has_unauthorized_membership_path,
       array_agg(DISTINCT pg_get_userbyid(reachable_oid))
         FILTER (WHERE reachable_oid <> root_oid) AS connected_roles
FROM application_membership_paths
GROUP BY application_role
ORDER BY application_role;

\echo 'Owner of every relation in public (review unexpected owners and relation kinds)'
SELECT n.nspname AS schema_name, c.relname, c.relkind,
       pg_get_userbyid(c.relowner) AS owner
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f', 'i', 'I')
ORDER BY c.relkind, c.relname;

\echo 'Protected integrity relations: expected owner is sentinelx_migrator'
WITH protected(relation_name) AS (
  SELECT unnest(ARRAY[
    'voice_events', 'policy_versions', 'evaluation_runs', 'structured_facts', 'producer_credentials',
    'conversation_evaluation_replays', 'conversation_evaluation_replay_facts',
    'finding_occurrences', 'finding_case_events', 'risk_model_versions',
    'risk_model_approval_events', 'risk_score_snapshots', 'operator_identities',
    'tenant_operator_memberships', 'tenant_operator_role_grants', 'operator_access_events',
    'incident_service_identities', 'tenant_incident_service_grants', 'incidents',
    'incident_case_links', 'incident_events'
  ])
)
SELECT protected.relation_name, c.relkind,
       pg_get_userbyid(c.relowner) AS owner,
       COALESCE(pg_get_userbyid(c.relowner) = 'sentinelx_migrator', false) AS owner_is_migrator,
       pg_get_userbyid(c.relowner) IN (
         'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
         'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
       ) AS owned_by_application_role
FROM protected
LEFT JOIN pg_class c ON c.oid = to_regclass(format('%I.%I', 'public', protected.relation_name))
ORDER BY protected.relation_name;

\echo 'Sequences backing protected integrity relations: expected owner is sentinelx_migrator'
WITH protected(sequence_name) AS (
  SELECT unnest(ARRAY[
    'voice_events_id_seq', 'evaluation_runs_id_seq', 'structured_facts_id_seq', 'finding_case_events_id_seq',
    'risk_model_approval_events_id_seq', 'risk_score_snapshots_id_seq',
    'tenant_operator_role_grants_id_seq', 'operator_access_events_id_seq',
    'tenant_incident_service_grants_id_seq', 'incidents_id_seq',
    'incident_case_links_id_seq', 'incident_events_id_seq'
  ])
)
SELECT protected.sequence_name, c.relkind,
       pg_get_userbyid(c.relowner) AS owner,
       COALESCE(pg_get_userbyid(c.relowner) = 'sentinelx_migrator', false) AS owner_is_migrator,
       pg_get_userbyid(c.relowner) IN (
         'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
         'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
       ) AS owned_by_application_role
FROM protected
LEFT JOIN pg_class c ON c.oid = to_regclass(format('%I.%I', 'public', protected.sequence_name))
ORDER BY protected.sequence_name;

\echo 'Protected trigger functions and attached relations: function owner must be sentinelx_migrator'
WITH protected(function_name, relation_name) AS (
  VALUES
    ('sentinelx_guard_policy_version_update', 'policy_versions'),
    ('sentinelx_reject_voice_event_mutation', 'voice_events'),
    ('sentinelx_reject_evaluation_run_mutation', 'evaluation_runs'),
    ('sentinelx_reject_structured_fact_mutation', 'structured_facts'),
    ('sentinelx_protect_producer_credential', 'producer_credentials'),
    ('sentinelx_reject_conversation_replay_mutation', 'conversation_evaluation_replays'),
    ('sentinelx_reject_conversation_replay_mutation', 'conversation_evaluation_replay_facts'),
    ('sentinelx_reject_finding_history_mutation', 'finding_occurrences'),
    ('sentinelx_reject_finding_history_mutation', 'finding_case_events'),
    ('sentinelx_reject_risk_history_mutation', 'risk_model_versions'),
    ('sentinelx_reject_risk_history_mutation', 'risk_model_approval_events'),
    ('sentinelx_reject_risk_history_mutation', 'risk_score_snapshots'),
    ('guard_operator_identities', 'operator_identities'),
    ('guard_operator_identities_no_delete', 'operator_identities'),
    ('guard_tenant_operator_memberships', 'tenant_operator_memberships'),
    ('guard_tenant_operator_memberships_no_delete', 'tenant_operator_memberships'),
    ('guard_tenant_operator_role_grants', 'tenant_operator_role_grants'),
    ('guard_tenant_operator_role_grants_update', 'tenant_operator_role_grants'),
    ('guard_operator_access_events', 'operator_access_events'),
    ('guard_operator_access_events_no_update', 'operator_access_events'),
    ('guard_incident_service_identities', 'incident_service_identities'),
    ('guard_incident_service_identities_no_delete', 'incident_service_identities'),
    ('guard_tenant_incident_service_grants', 'tenant_incident_service_grants'),
    ('guard_tenant_incident_service_grants_update', 'tenant_incident_service_grants'),
    ('guard_incidents_update', 'incidents'),
    ('guard_incidents_no_delete', 'incidents'),
    ('guard_incident_case_links_update', 'incident_case_links'),
    ('guard_incident_case_links_no_delete', 'incident_case_links'),
    ('guard_incident_events_append_only', 'incident_events'),
    ('check_incident_active_case_link', 'incidents'),
    ('check_incident_active_case_link', 'incident_case_links'),
    ('check_incident_audit_event', 'incidents')
)
SELECT protected.function_name, protected.relation_name,
       t.tgname AS trigger_name,
       t.tgenabled AS trigger_enabled_state,
       pg_get_userbyid(p.proowner) AS function_owner,
       COALESCE(pg_get_userbyid(p.proowner) = 'sentinelx_migrator', false) AS owner_is_migrator,
       COALESCE(t.oid IS NOT NULL AND t.tgenabled IN ('O', 'A')
                AND (protected.function_name <> 'sentinelx_reject_voice_event_mutation'
                     OR (t.tgtype = 27 AND t.tgqual IS NULL AND t.tgattr::text = '')),
                false) AS enabled_on_expected_relation,
       pg_get_userbyid(c.relowner) AS relation_owner,
       pg_get_userbyid(p.proowner) IN (
         'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
         'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
       ) AS owned_by_application_role
FROM protected
LEFT JOIN pg_proc p ON p.pronamespace = 'public'::regnamespace
  AND p.proname = protected.function_name AND p.pronargs = 0 AND p.prokind = 'f'
LEFT JOIN pg_class c ON c.oid = to_regclass(format('%I.%I', 'public', protected.relation_name))
LEFT JOIN pg_trigger t ON t.tgfoid = p.oid AND t.tgrelid = c.oid AND NOT t.tgisinternal
ORDER BY protected.function_name, protected.relation_name, t.tgname;

\echo 'Effective table-level operator_sessions privileges'
SELECT role_name,
       has_table_privilege(role_name, 'public.operator_sessions', 'SELECT') AS can_select,
       has_table_privilege(role_name, 'public.operator_sessions', 'INSERT') AS can_insert,
       has_table_privilege(role_name, 'public.operator_sessions', 'UPDATE') AS table_update,
       has_table_privilege(role_name, 'public.operator_sessions', 'DELETE') AS can_delete
FROM (VALUES ('sentinelx_api'), ('sentinelx_runtime')) AS roles(role_name);

\echo 'Effective API column UPDATE privileges on session and operational relations'
WITH requested(relation_name, column_name) AS (
  VALUES
    ('operator_sessions', 'access_token_encrypted'),
    ('operator_sessions', 'refresh_token_encrypted'),
    ('operator_sessions', 'last_seen_at'),
    ('operator_sessions', 'revoked_at'),
    ('operator_sessions', 'subject'),
    ('conversations', 'status'),
    ('conversations', 'first_sequence_no'),
    ('conversations', 'last_sequence_no'),
    ('conversations', 'updated_at'),
    ('conversations', 'tenant_id'),
    ('incidents', 'status'),
    ('incidents', 'assignee_operator_id'),
    ('incidents', 'version'),
    ('incidents', 'first_acknowledged_at'),
    ('incidents', 'first_investigated_at'),
    ('incidents', 'updated_at'),
    ('incidents', 'tenant_id'),
    ('incident_case_links', 'unlinked_at'),
    ('incident_case_links', 'case_id')
)
SELECT requested.relation_name, requested.column_name,
       has_column_privilege('sentinelx_api',
         format('%I.%I', 'public', requested.relation_name),
         requested.column_name, 'UPDATE') AS api_can_update
FROM requested
ORDER BY requested.relation_name, requested.column_name;

\echo 'Explicit PUBLIC table/column ACL entries on operator_sessions'
SELECT 'table' AS acl_scope, privilege_type, is_grantable
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
WHERE n.nspname = 'public' AND c.relname = 'operator_sessions'
  AND acl.grantee = 0
UNION ALL
SELECT 'column:' || a.attname, acl.privilege_type, acl.is_grantable
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL aclexplode(a.attacl) acl
WHERE n.nspname = 'public' AND c.relname = 'operator_sessions'
  AND a.attnum > 0 AND NOT a.attisdropped AND acl.grantee = 0
ORDER BY 1, 2;

\echo 'All creator default ACL entries (including PUBLIC and unrelated grantees for review)'
SELECT pg_get_userbyid(d.defaclrole) AS creator, COALESCE(n.nspname, '<global>') AS schema_name,
       d.defaclobjtype,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END AS grantee,
       acl.privilege_type, acl.is_grantable
FROM pg_default_acl d
LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
CROSS JOIN LATERAL aclexplode(d.defaclacl) acl

ORDER BY creator, schema_name, d.defaclobjtype, grantee, acl.privilege_type;

\echo 'Effective application-role privileges on public relations (including PUBLIC and membership paths)'
WITH application_roles(role_name) AS (
  VALUES ('sentinelx_api'), ('sentinelx_runtime'), ('sentinelx_credential_issuer'),
         ('sentinelx_policy_admin'), ('sentinelx_risk_admin'), ('sentinelx_provisioner')
)
SELECT application_roles.role_name, n.nspname AS schema_name, c.relname, c.relkind,
       has_table_privilege(application_roles.role_name, c.oid, 'SELECT') AS can_select,
       has_table_privilege(application_roles.role_name, c.oid, 'INSERT') AS can_insert,
       has_table_privilege(application_roles.role_name, c.oid, 'UPDATE') AS can_update,
       has_table_privilege(application_roles.role_name, c.oid, 'DELETE') AS can_delete,
       has_table_privilege(application_roles.role_name, c.oid, 'TRUNCATE') AS can_truncate,
       has_table_privilege(application_roles.role_name, c.oid, 'REFERENCES') AS can_reference,
       has_table_privilege(application_roles.role_name, c.oid, 'TRIGGER') AS can_trigger
FROM application_roles CROSS JOIN pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
ORDER BY application_roles.role_name, c.relname;

\echo 'Effective application-role column privileges on every public table column'
WITH application_roles(role_name) AS (
  VALUES ('sentinelx_api'), ('sentinelx_runtime'), ('sentinelx_credential_issuer'),
         ('sentinelx_policy_admin'), ('sentinelx_risk_admin'), ('sentinelx_provisioner')
)
SELECT application_roles.role_name, c.relname, a.attname,
       has_column_privilege(application_roles.role_name, c.oid, a.attnum, 'SELECT') AS can_select,
       has_column_privilege(application_roles.role_name, c.oid, a.attnum, 'INSERT') AS can_insert,
       has_column_privilege(application_roles.role_name, c.oid, a.attnum, 'UPDATE') AS can_update,
       has_column_privilege(application_roles.role_name, c.oid, a.attnum, 'REFERENCES') AS can_reference
FROM application_roles CROSS JOIN pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
  AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY application_roles.role_name, c.relname, a.attnum;

\echo 'Effective application-role sequence and routine privileges'
WITH application_roles(role_name) AS (
  VALUES ('sentinelx_api'), ('sentinelx_runtime'), ('sentinelx_credential_issuer'),
         ('sentinelx_policy_admin'), ('sentinelx_risk_admin'), ('sentinelx_provisioner')
)
SELECT application_roles.role_name, 'sequence' AS object_type,
       format('%I.%I', n.nspname, c.relname) AS object_name,
       has_sequence_privilege(application_roles.role_name, c.oid, 'USAGE') AS can_usage,
       has_sequence_privilege(application_roles.role_name, c.oid, 'SELECT') AS can_select,
       has_sequence_privilege(application_roles.role_name, c.oid, 'UPDATE') AS can_update
FROM application_roles CROSS JOIN pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind = 'S'
UNION ALL
SELECT application_roles.role_name, CASE WHEN p.prokind = 'p' THEN 'procedure' ELSE 'function' END,
       p.oid::regprocedure::text,
       has_function_privilege(application_roles.role_name, p.oid, 'EXECUTE'), false, false
FROM application_roles CROSS JOIN pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
ORDER BY 1, 2, 3;

\echo 'Effective schema and database creation privileges for all application roles'
SELECT r.rolname,
       has_schema_privilege(r.rolname, 'public', 'USAGE') AS public_usage,
       has_schema_privilege(r.rolname, 'public', 'CREATE') AS public_create,
       has_database_privilege(r.rolname, current_database(), 'CONNECT') AS database_connect,
       has_database_privilege(r.rolname, current_database(), 'CREATE') AS database_create,
       has_database_privilege(r.rolname, current_database(), 'TEMP') AS database_temp
FROM pg_roles r
WHERE r.rolname IN (
  'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
  'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
)
ORDER BY r.rolname;

\echo 'Explicit ACL entries for application roles and PUBLIC on public objects'
SELECT objects.object_type, objects.object_name, names.grantee,
       acl.privilege_type, acl.is_grantable
FROM (
  SELECT 'relation'::text AS object_type, format('%I.%I', n.nspname, c.relname) AS object_name,
         c.relowner AS owner_oid, c.relacl AS object_acl,
         CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END AS acl_kind
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
  UNION ALL
  SELECT 'routine', p.oid::regprocedure::text, p.proowner, p.proacl, 'f'::"char"
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
) objects
CROSS JOIN LATERAL aclexplode(COALESCE(object_acl, acldefault(acl_kind, owner_oid))) acl
CROSS JOIN LATERAL (SELECT CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END AS grantee) names
WHERE names.grantee = 'PUBLIC' OR names.grantee IN (
  'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
  'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
)
ORDER BY objects.object_type, objects.object_name, names.grantee, acl.privilege_type;

\echo 'Explicit schema ACL entries for PUBLIC and application roles'
SELECT 'schema'::text AS object_type, n.nspname AS object_name,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END AS grantee,
       acl.privilege_type, acl.is_grantable
FROM pg_namespace n
CROSS JOIN LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) acl
WHERE n.nspname = 'public'
  AND (acl.grantee = 0 OR acl.grantee IN (
    SELECT oid FROM pg_roles WHERE rolname IN (
      'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
      'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
    )
  ))
ORDER BY object_name, grantee, acl.privilege_type;

\echo 'Explicit database ACL entries for PUBLIC and application roles'
SELECT 'database'::text AS object_type, d.datname AS object_name,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END AS grantee,
       acl.privilege_type, acl.is_grantable
FROM pg_database d
CROSS JOIN LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) acl
WHERE d.datname = current_database()
  AND (acl.grantee = 0 OR acl.grantee IN (
    SELECT oid FROM pg_roles WHERE rolname IN (
      'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
      'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
    )
  ))
ORDER BY object_name, grantee, acl.privilege_type;

\echo 'Column ACL array diagnostic: original and flattened dimensions (NULL ACLs have no entries)'
WITH column_acl_arrays AS (
  SELECT format('%I.%I.%I', n.nspname, c.relname, a.attname) AS column_name,
         a.attacl AS original_acl,
         ARRAY(SELECT unnest(a.attacl)) AS flattened_acl
  FROM pg_attribute a
  JOIN pg_class c ON c.oid = a.attrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    AND a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
)
SELECT column_name, pg_typeof(original_acl)::text AS original_type,
       array_dims(original_acl) AS original_dimensions,
       pg_typeof(flattened_acl)::text AS flattened_type,
       array_dims(flattened_acl) AS flattened_dimensions,
       original_acl AS original_acl_value
FROM column_acl_arrays
WHERE array_ndims(original_acl) IS DISTINCT FROM 1
   OR array_ndims(flattened_acl) IS DISTINCT FROM 1
ORDER BY column_name;

\echo 'Explicit column ACL entries for PUBLIC and application roles on public relations'
SELECT 'column'::text AS object_type,
       format('%I.%I.%I', n.nspname, c.relname, a.attname) AS object_name,
       CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(acl.grantee) END AS grantee,
       acl.privilege_type, acl.is_grantable
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL unnest(a.attacl) AS column_acl(acl_item)
CROSS JOIN LATERAL aclexplode(ARRAY[column_acl.acl_item]) acl
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
  AND a.attnum > 0 AND NOT a.attisdropped
  AND (acl.grantee = 0 OR acl.grantee IN (
    SELECT oid FROM pg_roles WHERE rolname IN (
      'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
      'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
    )
  ))
ORDER BY object_name, grantee, acl.privilege_type;
