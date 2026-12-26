-- Run as a trusted database administrator after the complete Alembic upgrade.
-- Connect directly to the same target database and supply its exact name.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-runtime.sql

\set ON_ERROR_STOP on
-- Require psql --single-transaction (or an explicit caller transaction).
SAVEPOINT sentinelx_acl_atomic;
RELEASE SAVEPOINT sentinelx_acl_atomic;
\if :{?database_name}
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'supply the target database with -v database_name=<database>'; END $guard$;
\endif

SELECT current_database() = :'database_name' AS sentinelx_target_database_matches \gset
\if :sentinelx_target_database_matches
\else
  DO $guard$ BEGIN RAISE EXCEPTION 'connected database does not match database_name'; END $guard$;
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
  public.voice_events, public.conversations,
  public.policy_versions, public.outbox_records, public.processing_receipts,
  public.evaluation_runs, public.structured_facts, public.producer_credentials,
  public.conversation_evaluation_replays, public.conversation_evaluation_replay_facts,
  public.consumer_dead_letters, public.finding_cases, public.finding_occurrences,
  public.finding_case_events, public.finding_generation_jobs, public.risk_model_versions,
  public.risk_model_approval_events, public.risk_score_snapshots, public.risk_generation_jobs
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
  public.evaluation_runs,
  public.conversation_evaluation_replays, public.conversation_evaluation_replay_facts,
  public.finding_occurrences, public.finding_case_events,
  public.risk_score_snapshots
TO sentinelx_runtime;
GRANT INSERT, UPDATE ON TABLE
  public.processing_receipts, public.consumer_dead_letters, public.finding_cases,
  public.finding_generation_jobs, public.risk_generation_jobs
TO sentinelx_runtime;
GRANT UPDATE ON TABLE public.outbox_records TO sentinelx_runtime;
-- Replay locks a conversation with SELECT FOR UPDATE. PostgreSQL requires
-- UPDATE on at least one column, even though replay does not mutate the row.
GRANT UPDATE (updated_at) ON TABLE public.conversations TO sentinelx_runtime;
-- Only runtime-inserted serial IDs get USAGE. No sequence SELECT privilege is
-- granted (which would expose sequence last_value).
GRANT USAGE ON SEQUENCE
  public.processing_receipts_id_seq, public.evaluation_runs_id_seq,
  public.consumer_dead_letters_id_seq, public.finding_cases_id_seq,
  public.finding_case_events_id_seq, public.finding_generation_jobs_id_seq,
  public.risk_score_snapshots_id_seq, public.risk_generation_jobs_id_seq
TO sentinelx_runtime;

\ir postgres-assert-application-acls.sql
