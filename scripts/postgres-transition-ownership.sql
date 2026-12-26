-- Explicit transition for an existing installation whose application objects
-- are owned by a legacy migration role. Review the inventory and prerequisites
-- in docs/database-role-provisioning.md before running this file.
-- Run as the current owner of every listed object (or a trusted DBA) connected
-- directly to the intended application DB. This allowlist is never database-wide.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-transition-ownership.sql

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

DO $$
DECLARE object_name text;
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
        IF to_regclass(format('%I.%I', 'public', object_name)) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE %I.%I OWNER TO %I', 'public', object_name, 'sentinelx_migrator');
        END IF;
    END LOOP;

    FOREACH object_name IN ARRAY ARRAY[
        'voice_events_id_seq', 'outbox_records_id_seq', 'processing_receipts_id_seq',
        'evaluation_runs_id_seq', 'structured_facts_id_seq', 'consumer_dead_letters_id_seq',
        'finding_cases_id_seq', 'finding_case_events_id_seq', 'finding_generation_jobs_id_seq',
        'risk_model_approval_events_id_seq', 'risk_score_snapshots_id_seq',
        'risk_generation_jobs_id_seq', 'tenant_operator_role_grants_id_seq',
        'operator_access_events_id_seq', 'tenant_incident_service_grants_id_seq',
        'incidents_id_seq', 'incident_case_links_id_seq', 'incident_events_id_seq'
    ] LOOP
        IF to_regclass(format('%I.%I', 'public', object_name)) IS NOT NULL THEN
            EXECUTE format('ALTER SEQUENCE %I.%I OWNER TO %I', 'public', object_name, 'sentinelx_migrator');
        END IF;
    END LOOP;

    FOREACH object_name IN ARRAY ARRAY[
        'sentinelx_guard_policy_version_update',
        'sentinelx_reject_voice_event_mutation',
        'sentinelx_reject_evaluation_run_mutation',
        'sentinelx_reject_structured_fact_mutation',
        'sentinelx_protect_producer_credential',
        'sentinelx_reject_conversation_replay_mutation',
        'sentinelx_reject_finding_history_mutation',
        'sentinelx_reject_risk_history_mutation',
        'guard_operator_identities', 'guard_operator_identities_no_delete',
        'guard_tenant_operator_memberships', 'guard_tenant_operator_memberships_no_delete',
        'guard_tenant_operator_role_grants', 'guard_tenant_operator_role_grants_update',
        'guard_operator_access_events',
        'guard_incident_service_identities', 'guard_incident_service_identities_no_delete',
        'guard_tenant_incident_service_grants',
        'guard_tenant_incident_service_grants_update',
        'guard_incident_events_append_only', 'guard_incidents_update',
        'guard_incident_case_links_update', 'guard_incidents_no_delete',
        'guard_incident_case_links_no_delete', 'check_incident_active_case_link',
        'check_incident_audit_event', 'guard_operator_access_events_no_update'
    ] LOOP
        IF to_regprocedure(format('%I.%I()', 'public', object_name)) IS NOT NULL THEN
            EXECUTE format('ALTER FUNCTION %I.%I() OWNER TO %I', 'public', object_name, 'sentinelx_migrator');
        END IF;
    END LOOP;
END $$;
