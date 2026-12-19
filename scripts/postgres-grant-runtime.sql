-- Run as a trusted database administrator after the complete Alembic upgrade.
-- Connect directly to the same target database and supply its exact name.
-- Example: psql "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-runtime.sql

\set ON_ERROR_STOP on
\if :{?database_name}
\else
  \echo 'ERROR: supply the target database with -v database_name=<database>'
  \quit 3
\endif

SELECT current_database() = :'database_name' AS sentinelx_target_database_matches \gset
\if :sentinelx_target_database_matches
\else
  \echo 'ERROR: connected database does not match database_name; no grants changed'
  \quit 3
\endif

\ir postgres-assert-no-application-role-memberships.sql
\ir postgres-assert-migrator-integrity-ownership.sql
\ir postgres-assert-no-application-object-owners.sql

-- Remove legacy direct/PUBLIC/default ACL paths, then reapply this role's
-- explicit worker allowlist.
\set application_role sentinelx_runtime
\ir postgres-normalize-application-acls.sql

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_auth_members
        WHERE member = (SELECT oid FROM pg_roles WHERE rolname = 'sentinelx_runtime')
           OR roleid = (SELECT oid FROM pg_roles WHERE rolname = 'sentinelx_runtime')
    ) THEN
        RAISE EXCEPTION 'sentinelx_runtime participates in role membership; review it manually';
    END IF;
    IF has_schema_privilege('sentinelx_runtime', 'public', 'CREATE')
       OR has_database_privilege('sentinelx_runtime', current_database(), 'CREATE')
       OR has_database_privilege('sentinelx_runtime', current_database(), 'TEMP') THEN
        RAISE EXCEPTION 'sentinelx_runtime retains schema/database creation privileges; review PUBLIC ACLs and ownership';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f', 'i', 'I')
          AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = 'sentinelx_runtime')
    ) THEN
        RAISE EXCEPTION 'sentinelx_runtime owns a public relation; use the reviewed ownership transition';
    END IF;
END $$;

GRANT SELECT ON TABLE
  public.voice_events, public.conversations, public.policy_identities,
  public.policy_versions, public.outbox_records, public.processing_receipts,
  public.evaluation_runs, public.structured_facts, public.producer_credentials,
  public.conversation_evaluation_replays, public.conversation_evaluation_replay_facts,
  public.consumer_dead_letters, public.finding_cases, public.finding_occurrences,
  public.finding_case_events, public.finding_generation_jobs, public.risk_model_versions,
  public.risk_model_approval_events, public.risk_score_snapshots, public.risk_generation_jobs,
  public.operator_identities, public.tenant_operator_memberships,
  public.tenant_operator_role_grants, public.operator_access_events,
  public.incident_service_identities, public.tenant_incident_service_grants,
  public.incidents, public.incident_case_links, public.incident_events
TO sentinelx_runtime;
-- Existing installations may have received the former API session grants.
-- Workers have no operator-session responsibility, so remove all direct access.
REVOKE ALL PRIVILEGES ON TABLE public.operator_sessions FROM sentinelx_runtime;
-- Table-level REVOKE does not clear separately granted column ACLs.
REVOKE ALL PRIVILEGES (
  session_id, cookie_hash, issuer, subject, workos_session_id,
  access_token_encrypted, refresh_token_encrypted, csrf_hash,
  created_at, last_seen_at, expires_at, revoked_at
) ON TABLE public.operator_sessions FROM sentinelx_runtime;

-- Remove administrative writes previously present in this runtime grant file.
-- Keep SELECT for producer authentication/replay and policy/risk evaluation.
REVOKE INSERT, UPDATE ON TABLE public.producer_credentials FROM sentinelx_runtime;
REVOKE INSERT, UPDATE ON TABLE public.policy_identities, public.policy_versions FROM sentinelx_runtime;
REVOKE INSERT, UPDATE ON TABLE public.risk_model_versions FROM sentinelx_runtime;
REVOKE INSERT ON TABLE public.risk_model_approval_events FROM sentinelx_runtime;
REVOKE USAGE ON SEQUENCE public.risk_model_approval_events_id_seq FROM sentinelx_runtime;
-- Remove DELETE left by older runtime grant-script versions on existing databases.
REVOKE DELETE ON TABLE public.finding_cases FROM sentinelx_runtime;

-- Workers use this role; API-specific operations and browser sessions use
-- sentinelx_api. Writes below cover the workers' actual processing paths.
GRANT INSERT ON TABLE
  public.voice_events, public.evaluation_runs, public.structured_facts,
  public.conversation_evaluation_replays, public.conversation_evaluation_replay_facts,
  public.finding_occurrences, public.finding_case_events,
  public.risk_score_snapshots,
  public.incident_events
TO sentinelx_runtime;
GRANT INSERT, UPDATE ON TABLE
  public.conversations, public.outbox_records, public.processing_receipts,
  public.consumer_dead_letters, public.finding_cases, public.finding_generation_jobs,
  public.risk_generation_jobs, public.incidents, public.incident_case_links
TO sentinelx_runtime;
-- Only runtime-inserted serial IDs get USAGE. No sequence SELECT privilege is
-- granted (which would expose sequence last_value).
GRANT USAGE ON SEQUENCE
  public.voice_events_id_seq, public.outbox_records_id_seq, public.processing_receipts_id_seq,
  public.evaluation_runs_id_seq, public.structured_facts_id_seq,
  public.consumer_dead_letters_id_seq, public.finding_cases_id_seq,
  public.finding_case_events_id_seq, public.finding_generation_jobs_id_seq,
  public.risk_score_snapshots_id_seq,
  public.risk_generation_jobs_id_seq, public.incidents_id_seq,
  public.incident_case_links_id_seq, public.incident_events_id_seq
TO sentinelx_runtime;
