-- Ownership-only fragment for the supported public object set.
-- Complete integrity guarantees also require postgres-assert-migrator-integrity-ownership.sql.
-- Read-only. Ownership changes remain exclusively in the reviewed transition.
\set ON_ERROR_STOP on
DO $$
DECLARE
    object_name text;
    object_oid oid;
    owner_name text;
    obj record;
BEGIN
    FOREACH object_name IN ARRAY ARRAY[
        'alembic_version', 'voice_events', 'outbox_records', 'conversations',
        'policy_identities', 'policy_versions', 'processing_receipts',
        'evaluation_runs', 'structured_facts', 'producer_credentials',
        'conversation_evaluation_replays', 'conversation_evaluation_replay_facts',
        'consumer_dead_letters', 'finding_cases', 'finding_occurrences',
        'finding_case_events', 'finding_generation_jobs', 'risk_model_versions',
        'risk_model_approval_events', 'risk_score_snapshots', 'risk_generation_jobs',
        'operator_identities', 'tenant_operator_memberships',
        'tenant_operator_role_grants', 'operator_access_events',
        'incident_service_identities', 'tenant_incident_service_grants',
        'incidents', 'incident_case_links', 'incident_events', 'operator_sessions'
    ] LOOP
        object_oid := to_regclass(format('%I.%I', 'public', object_name));
        IF object_oid IS NOT NULL THEN
            SELECT pg_get_userbyid(c.relowner) INTO owner_name
            FROM pg_class c WHERE c.oid = object_oid;
            IF owner_name <> 'sentinelx_migrator' THEN
                RAISE EXCEPTION 'public relation % must be owned by sentinelx_migrator', object_name;
            END IF;
        END IF;
    END LOOP;

    FOR obj IN
        SELECT p.proname, p.proargtypes, pg_get_userbyid(p.proowner) AS owner
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
    LOOP
        IF obj.proname = ANY(ARRAY[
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
        ]) AND obj.owner <> 'sentinelx_migrator' THEN
            RAISE EXCEPTION 'protected public function % must be owned by sentinelx_migrator', obj.proname;
        END IF;
    END LOOP;

    FOREACH object_name IN ARRAY ARRAY[
        'consumer_dead_letters_id_seq', 'evaluation_runs_id_seq', 'finding_case_events_id_seq',
        'finding_cases_id_seq', 'finding_generation_jobs_id_seq', 'incident_case_links_id_seq',
        'incident_events_id_seq', 'incidents_id_seq', 'operator_access_events_id_seq',
        'outbox_records_id_seq', 'processing_receipts_id_seq', 'risk_generation_jobs_id_seq',
        'risk_model_approval_events_id_seq', 'risk_score_snapshots_id_seq', 'structured_facts_id_seq',
        'tenant_incident_service_grants_id_seq', 'tenant_operator_role_grants_id_seq', 'voice_events_id_seq'
    ] LOOP
        object_oid := to_regclass(format('%I.%I', 'public', object_name));
        IF object_oid IS NOT NULL THEN
            SELECT pg_get_userbyid(c.relowner) INTO owner_name
            FROM pg_class c WHERE c.oid = object_oid;
            IF owner_name <> 'sentinelx_migrator' THEN
                RAISE EXCEPTION 'public sequence % must be owned by sentinelx_migrator', object_name;
            END IF;
        END IF;
    END LOOP;
END $$;
