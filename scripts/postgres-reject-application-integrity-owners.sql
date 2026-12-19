-- Shared psql fragment: reject application-role ownership of known integrity
-- relations, their backing sequences, or protected trigger functions. Missing
-- objects are allowed here so fresh bootstrap can precede Alembic migrations.
\set ON_ERROR_STOP on
DO $$
DECLARE
    object_name text;
    object_oid oid;
    object_owner text;
    app_roles text[] := ARRAY[
        'sentinelx_api', 'sentinelx_runtime', 'sentinelx_credential_issuer',
        'sentinelx_policy_admin', 'sentinelx_risk_admin', 'sentinelx_provisioner'
    ];
BEGIN
    FOREACH object_name IN ARRAY ARRAY[
        'policy_versions', 'evaluation_runs', 'structured_facts', 'producer_credentials',
        'conversation_evaluation_replays', 'conversation_evaluation_replay_facts',
        'finding_occurrences', 'finding_case_events', 'risk_model_versions',
        'risk_model_approval_events', 'risk_score_snapshots', 'operator_identities',
        'tenant_operator_memberships', 'tenant_operator_role_grants', 'operator_access_events',
        'incident_service_identities', 'tenant_incident_service_grants', 'incidents',
        'incident_case_links', 'incident_events',
        'evaluation_runs_id_seq', 'structured_facts_id_seq', 'finding_case_events_id_seq',
        'risk_model_approval_events_id_seq', 'risk_score_snapshots_id_seq',
        'tenant_operator_role_grants_id_seq', 'operator_access_events_id_seq',
        'tenant_incident_service_grants_id_seq', 'incidents_id_seq',
        'incident_case_links_id_seq', 'incident_events_id_seq'
    ] LOOP
        object_oid := to_regclass(format('%I.%I', 'public', object_name));
        IF object_oid IS NOT NULL THEN
            SELECT pg_get_userbyid(relowner) INTO object_owner FROM pg_class WHERE oid = object_oid;
            IF object_owner = ANY(app_roles) THEN
                RAISE EXCEPTION 'protected integrity object % is owned by an application role', object_name;
            END IF;
        END IF;
    END LOOP;

    FOREACH object_name IN ARRAY ARRAY[
        'sentinelx_guard_policy_version_update',
        'sentinelx_reject_evaluation_run_mutation',
        'sentinelx_reject_structured_fact_mutation',
        'sentinelx_protect_producer_credential',
        'sentinelx_reject_conversation_replay_mutation',
        'sentinelx_reject_finding_history_mutation',
        'sentinelx_reject_risk_history_mutation',
        'guard_operator_identities', 'guard_operator_identities_no_delete',
        'guard_tenant_operator_memberships', 'guard_tenant_operator_memberships_no_delete',
        'guard_tenant_operator_role_grants', 'guard_tenant_operator_role_grants_update',
        'guard_operator_access_events', 'guard_operator_access_events_no_delete',
        'guard_operator_access_events_no_update',
        'guard_incident_service_identities', 'guard_incident_service_identities_no_delete',
        'guard_tenant_incident_service_grants', 'guard_tenant_incident_service_grants_no_delete',
        'guard_tenant_incident_service_grants_update',
        'guard_incidents_update', 'guard_incidents_no_delete',
        'guard_incident_case_links_update', 'guard_incident_case_links_no_delete',
        'guard_incident_events_append_only', 'check_incident_active_case_link',
        'check_incident_audit_event'
    ] LOOP
        object_oid := to_regprocedure(format('%I.%I()', 'public', object_name));
        IF object_oid IS NOT NULL THEN
            SELECT pg_get_userbyid(proowner) INTO object_owner FROM pg_proc WHERE oid = object_oid;
            IF object_owner = ANY(app_roles) THEN
                RAISE EXCEPTION 'protected trigger function % is owned by an application role', object_name;
            END IF;
        END IF;
    END LOOP;
END $$;
