-- Shared psql fragment for post-migration grant scripts. Every protected
-- integrity object must exist and remain migrator-owned before ACLs are changed.
\set ON_ERROR_STOP on
DO $$
DECLARE
    object_name text;
    object_oid oid;
    object_owner text;
    relation_kind "char";
    expected record;
    function_oid oid;
    relation_oid oid;
BEGIN
    FOREACH object_name IN ARRAY ARRAY[
        'voice_events', 'policy_versions', 'evaluation_runs', 'structured_facts', 'producer_credentials',
        'conversation_evaluation_replays', 'conversation_evaluation_replay_facts',
        'finding_occurrences', 'finding_case_events', 'risk_model_versions',
        'risk_model_approval_events', 'risk_score_snapshots', 'operator_identities',
        'tenant_operator_memberships', 'tenant_operator_role_grants', 'operator_access_events',
        'incident_service_identities', 'tenant_incident_service_grants', 'incidents',
        'incident_case_links', 'incident_events'
    ] LOOP
        object_oid := to_regclass(format('%I.%I', 'public', object_name));
        IF object_oid IS NULL THEN
            RAISE EXCEPTION 'protected integrity relation % is missing', object_name;
        END IF;
        SELECT relkind INTO relation_kind FROM pg_class WHERE oid = object_oid;
        SELECT pg_get_userbyid(relowner) INTO object_owner FROM pg_class WHERE oid = object_oid;
        IF relation_kind NOT IN ('r', 'p') OR object_owner <> 'sentinelx_migrator' THEN
            RAISE EXCEPTION 'protected integrity relation % must be owned by sentinelx_migrator', object_name;
        END IF;
    END LOOP;

    FOREACH object_name IN ARRAY ARRAY[
        'voice_events_id_seq', 'evaluation_runs_id_seq', 'structured_facts_id_seq', 'finding_case_events_id_seq',
        'risk_model_approval_events_id_seq', 'risk_score_snapshots_id_seq',
        'tenant_operator_role_grants_id_seq', 'operator_access_events_id_seq',
        'tenant_incident_service_grants_id_seq', 'incidents_id_seq',
        'incident_case_links_id_seq', 'incident_events_id_seq'
    ] LOOP
        object_oid := to_regclass(format('%I.%I', 'public', object_name));
        IF object_oid IS NULL THEN
            RAISE EXCEPTION 'protected integrity sequence % is missing', object_name;
        END IF;
        SELECT relkind INTO relation_kind FROM pg_class WHERE oid = object_oid;
        SELECT pg_get_userbyid(relowner) INTO object_owner FROM pg_class WHERE oid = object_oid;
        IF relation_kind <> 'S' OR object_owner <> 'sentinelx_migrator' THEN
            RAISE EXCEPTION 'protected integrity sequence % must be owned by sentinelx_migrator', object_name;
        END IF;
    END LOOP;

    FOR expected IN
        SELECT * FROM (VALUES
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
        ) AS protected(function_name, relation_name)
    LOOP
        function_oid := to_regprocedure(format('%I.%I()', 'public', expected.function_name));
        relation_oid := to_regclass(format('%I.%I', 'public', expected.relation_name));
        IF function_oid IS NULL OR relation_oid IS NULL THEN
            RAISE EXCEPTION 'protected trigger function % or relation % is missing',
                expected.function_name, expected.relation_name;
        END IF;
        SELECT pg_get_userbyid(proowner) INTO object_owner FROM pg_proc WHERE oid = function_oid;
        IF object_owner <> 'sentinelx_migrator' OR NOT EXISTS (
            SELECT 1 FROM pg_trigger
            WHERE tgfoid = function_oid AND tgrelid = relation_oid AND NOT tgisinternal
              AND tgenabled IN ('O', 'A')
              -- Unconditional BEFORE UPDATE OR DELETE FOR EACH ROW.
              AND (expected.function_name <> 'sentinelx_reject_voice_event_mutation'
                   OR (tgtype = 27 AND tgqual IS NULL AND tgattr::text = ''))
        ) THEN
            RAISE EXCEPTION 'protected trigger function % on % must be enabled, attached and owned by sentinelx_migrator',
                expected.function_name, expected.relation_name;
        END IF;
    END LOOP;
END $$;
