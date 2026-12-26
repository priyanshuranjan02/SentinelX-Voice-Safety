-- Reviewed public objects for a dedicated SentinelX database. Reject unknown
-- objects before revoking PUBLIC. Extend this list in the migration review.

\set ON_ERROR_STOP on
DO $$
DECLARE
    allowed_tables text[] := ARRAY['alembic_version', 'consumer_dead_letters', 'conversation_evaluation_replay_facts', 'conversation_evaluation_replays', 'conversations', 'evaluation_runs', 'finding_case_events', 'finding_cases', 'finding_generation_jobs', 'finding_occurrences', 'incident_case_links', 'incident_events', 'incident_service_identities', 'incidents', 'operator_access_events', 'operator_identities', 'operator_sessions', 'outbox_records', 'policy_identities', 'policy_versions', 'processing_receipts', 'producer_credentials', 'risk_generation_jobs', 'risk_model_approval_events', 'risk_model_versions', 'risk_score_snapshots', 'structured_facts', 'tenant_incident_service_grants', 'tenant_operator_memberships', 'tenant_operator_role_grants', 'voice_events']::text[];
    allowed_sequences text[] := ARRAY['consumer_dead_letters_id_seq', 'evaluation_runs_id_seq', 'finding_case_events_id_seq', 'finding_cases_id_seq', 'finding_generation_jobs_id_seq', 'incident_case_links_id_seq', 'incident_events_id_seq', 'incidents_id_seq', 'operator_access_events_id_seq', 'outbox_records_id_seq', 'processing_receipts_id_seq', 'risk_generation_jobs_id_seq', 'risk_model_approval_events_id_seq', 'risk_score_snapshots_id_seq', 'structured_facts_id_seq', 'tenant_incident_service_grants_id_seq', 'tenant_operator_role_grants_id_seq', 'voice_events_id_seq']::text[];
    allowed_functions text[] := ARRAY['check_incident_active_case_link', 'check_incident_audit_event', 'guard_incident_case_links_no_delete', 'guard_incident_case_links_update', 'guard_incident_events_append_only', 'guard_incident_service_identities', 'guard_incident_service_identities_no_delete', 'guard_incidents_no_delete', 'guard_incidents_update', 'guard_operator_access_events', 'guard_operator_access_events_no_update', 'guard_operator_identities', 'guard_operator_identities_no_delete', 'guard_tenant_incident_service_grants', 'guard_tenant_incident_service_grants_update', 'guard_tenant_operator_memberships', 'guard_tenant_operator_memberships_no_delete', 'guard_tenant_operator_role_grants', 'guard_tenant_operator_role_grants_update', 'sentinelx_guard_policy_version_update', 'sentinelx_protect_producer_credential', 'sentinelx_reject_conversation_replay_mutation', 'sentinelx_reject_evaluation_run_mutation', 'sentinelx_reject_finding_history_mutation', 'sentinelx_reject_risk_history_mutation', 'sentinelx_reject_structured_fact_mutation', 'sentinelx_reject_voice_event_mutation']::text[];
    obj record;
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_namespace
        WHERE nspname NOT IN ('public', 'information_schema') AND nspname !~ '^pg_'
    ) THEN
        RAISE EXCEPTION 'additional user schemas are unsupported for global default ACL normalization';
    END IF;
    FOR obj IN
        SELECT c.oid, c.relname, c.relkind
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
    LOOP
        IF obj.relkind IN ('i', 'I') THEN
            IF NOT EXISTS (
                SELECT 1 FROM pg_index i JOIN pg_class t ON t.oid = i.indrelid
                WHERE i.indexrelid = obj.oid AND t.relname = ANY(allowed_tables)
                  AND t.relnamespace = 'public'::regnamespace
            ) THEN
                RAISE EXCEPTION 'unsupported public index %', obj.relname;
            END IF;
        ELSIF NOT ((obj.relkind IN ('r', 'p') AND obj.relname = ANY(allowed_tables))
                OR (obj.relkind = 'S' AND obj.relname = ANY(allowed_sequences))) THEN
            RAISE EXCEPTION 'unsupported public relation %', obj.relname;
        END IF;
    END LOOP;
    FOR obj IN
        SELECT p.proname, p.pronargs, p.prorettype, p.prokind
        FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
    LOOP
        IF NOT (obj.proname = ANY(allowed_functions) AND obj.pronargs = 0
                AND obj.prokind = 'f' AND obj.prorettype = 'trigger'::regtype) THEN
            RAISE EXCEPTION 'unsupported public routine %', obj.proname;
        END IF;
    END LOOP;
    IF EXISTS (
        SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public' AND t.typrelid = 0
          AND NOT EXISTS (SELECT 1 FROM pg_type base WHERE base.typarray = t.oid)
    ) THEN
        RAISE EXCEPTION 'unsupported standalone public type; review normalization scope';
    END IF;
END $$;
