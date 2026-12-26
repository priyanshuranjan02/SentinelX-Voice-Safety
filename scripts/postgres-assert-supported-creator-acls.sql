-- Read-only creator compatibility guard, separate from object/name scope.
-- Only the current trusted administrator and designated migrator may retain
-- CREATE on public. Existing-schema owners must use the explicit ownership
-- transition before bootstrap; object ownership alone is never an exception.
\set ON_ERROR_STOP on
DO $$
DECLARE
    supported_relations text[] := ARRAY[
        'alembic_version', 'consumer_dead_letters', 'conversation_evaluation_replay_facts',
        'conversation_evaluation_replays', 'conversations', 'evaluation_runs',
        'finding_case_events', 'finding_cases', 'finding_generation_jobs', 'finding_occurrences',
        'incident_case_links', 'incident_events', 'incident_service_identities', 'incidents',
        'operator_access_events', 'operator_identities', 'operator_sessions', 'outbox_records',
        'policy_identities', 'policy_versions', 'processing_receipts', 'producer_credentials',
        'risk_generation_jobs', 'risk_model_approval_events', 'risk_model_versions',
        'risk_score_snapshots', 'structured_facts', 'tenant_incident_service_grants',
        'tenant_operator_memberships', 'tenant_operator_role_grants', 'voice_events'
    ];
    supported_sequences text[] := ARRAY[
        'consumer_dead_letters_id_seq', 'evaluation_runs_id_seq', 'finding_case_events_id_seq',
        'finding_cases_id_seq', 'finding_generation_jobs_id_seq', 'incident_case_links_id_seq',
        'incident_events_id_seq', 'incidents_id_seq', 'operator_access_events_id_seq',
        'outbox_records_id_seq', 'processing_receipts_id_seq', 'risk_generation_jobs_id_seq',
        'risk_model_approval_events_id_seq', 'risk_score_snapshots_id_seq', 'structured_facts_id_seq',
        'tenant_incident_service_grants_id_seq', 'tenant_operator_role_grants_id_seq', 'voice_events_id_seq'
    ];
    supported_routines text[] := ARRAY[
        'check_incident_active_case_link', 'check_incident_audit_event',
        'guard_incident_case_links_no_delete', 'guard_incident_case_links_update',
        'guard_incident_events_append_only', 'guard_incident_service_identities',
        'guard_incident_service_identities_no_delete', 'guard_incidents_no_delete',
        'guard_incidents_update', 'guard_operator_access_events',
        'guard_operator_access_events_no_update', 'guard_operator_identities',
        'guard_operator_identities_no_delete', 'guard_tenant_incident_service_grants',
        'guard_tenant_incident_service_grants_update', 'guard_tenant_operator_memberships',
        'guard_tenant_operator_memberships_no_delete', 'guard_tenant_operator_role_grants',
        'guard_tenant_operator_role_grants_update', 'sentinelx_guard_policy_version_update',
        'sentinelx_protect_producer_credential', 'sentinelx_reject_conversation_replay_mutation',
        'sentinelx_reject_evaluation_run_mutation', 'sentinelx_reject_finding_history_mutation',
        'sentinelx_reject_risk_history_mutation', 'sentinelx_reject_structured_fact_mutation', 'sentinelx_reject_voice_event_mutation'
    ];
    offending_creator text;
    app_roles text[] := ARRAY[
        'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
        'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
    ];
BEGIN
    -- Ownership changes the diagnostic only. Reject every unsupported creator
    -- before evaluating defaults (including implicit PUBLIC type USAGE).
    SELECT r.rolname INTO offending_creator FROM pg_roles r
        WHERE NOT r.rolsuper
          AND r.rolname NOT IN ('sentinelx_migrator', 'pg_database_owner')
          AND has_schema_privilege(r.oid, 'public', 'CREATE')
          AND (r.rolname = ANY(app_roles) OR r.rolname <> current_user)
        ORDER BY r.rolname LIMIT 1;
    IF FOUND THEN
        IF EXISTS (
            SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = offending_creator)
              AND ((c.relkind IN ('r', 'p') AND c.relname = ANY(supported_relations))
                   OR (c.relkind = 'S' AND c.relname = ANY(supported_sequences)))
            UNION ALL
            SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public' AND p.proowner = (SELECT oid FROM pg_roles WHERE rolname = offending_creator)
              AND p.proname = ANY(supported_routines)
        ) THEN
            RAISE EXCEPTION 'supported public objects have a non-migrator owner; run the explicit ownership transition';
        END IF;
        RAISE EXCEPTION 'unexpected public schema creator; review schema privileges';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_roles creator
        CROSS JOIN (VALUES
            ('r'::"char", 'r'::"char"), ('S'::"char", 's'::"char"),
            ('f'::"char", 'f'::"char"), ('T'::"char", 'T'::"char"),
            ('n'::"char", 'n'::"char")
        ) kinds(default_kind, acl_kind)
        LEFT JOIN pg_default_acl global_acl
          ON global_acl.defaclrole = creator.oid
         AND global_acl.defaclnamespace = 0
         AND global_acl.defaclobjtype = kinds.default_kind
        CROSS JOIN LATERAL (
            SELECT unnest(COALESCE(
                global_acl.defaclacl,
                acldefault(kinds.acl_kind, creator.oid)
            )) AS acl_item, global_acl.oid IS NULL AS is_implicit
            UNION ALL
            SELECT unnest(d.defaclacl), false
            FROM pg_default_acl d
            WHERE d.defaclrole = creator.oid
              AND d.defaclnamespace = 'public'::regnamespace
              AND d.defaclobjtype = kinds.default_kind
        ) defaults
        CROSS JOIN LATERAL aclexplode(ARRAY[defaults.acl_item]) acl
        WHERE creator.rolname <> 'pg_database_owner'
          AND NOT creator.rolsuper
          AND has_schema_privilege(creator.oid, 'public', 'CREATE')
          AND (
              acl.grantee IN (SELECT oid FROM pg_roles WHERE rolname = ANY(app_roles))
              OR (acl.grantee = 0 AND NOT (
                  NOT acl.is_grantable AND (
                      (kinds.default_kind = 'f' AND acl.privilege_type = 'EXECUTE')
                      -- Only the built-in type default is compatible before cleanup.
                      OR (kinds.default_kind = 'T' AND defaults.is_implicit
                          AND acl.privilege_type = 'USAGE')
                  )
              ))
          )
    ) THEN
        RAISE EXCEPTION 'unsupported public object creator has unsafe application/PUBLIC default ACLs';
    END IF;
END $$;
