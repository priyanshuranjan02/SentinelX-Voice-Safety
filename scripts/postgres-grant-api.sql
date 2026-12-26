-- Run as a trusted database administrator after the complete Alembic upgrade.
-- Connect to the intended database and supply its exact name.
-- Example: psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v database_name=sentinelx_test \
--   -v ON_ERROR_STOP=1 -f scripts/postgres-grant-api.sql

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

-- Normalize legacy direct, column, routine, sequence, PUBLIC and default ACLs.
\set application_role sentinelx_api
\ir postgres-normalize-application-acls.sql

-- Session grants may have existed at table or column level. Clear both the API
-- and PUBLIC ACLs before reconstructing the exact session allowlist.
REVOKE ALL PRIVILEGES ON TABLE public.operator_sessions FROM sentinelx_api, PUBLIC;
REVOKE ALL PRIVILEGES (
  session_id, cookie_hash, issuer, subject, workos_session_id,
  access_token_encrypted, refresh_token_encrypted, csrf_hash,
  created_at, last_seen_at, expires_at, revoked_at
) ON TABLE public.operator_sessions FROM sentinelx_api, PUBLIC;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_auth_members
        WHERE member = (SELECT oid FROM pg_roles WHERE rolname = 'sentinelx_api')
           OR roleid = (SELECT oid FROM pg_roles WHERE rolname = 'sentinelx_api')
    ) THEN
        RAISE EXCEPTION 'sentinelx_api participates in role membership; review it manually';
    END IF;
    IF has_schema_privilege('sentinelx_api', 'public', 'CREATE')
       OR has_database_privilege('sentinelx_api', current_database(), 'CREATE')
       OR has_database_privilege('sentinelx_api', current_database(), 'TEMP') THEN
        RAISE EXCEPTION 'sentinelx_api retains schema/database creation privileges; review PUBLIC ACLs and ownership';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f', 'i', 'I')
          AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = 'sentinelx_api')
    ) THEN
        RAISE EXCEPTION 'sentinelx_api owns a public relation; use the reviewed ownership transition';
    END IF;
END $$;

-- The API's event/fact and authenticated incident routes. Workers retain their
-- own operational grants through postgres-grant-runtime.sql.
GRANT SELECT ON TABLE
  public.voice_events, public.conversations, public.structured_facts,
  public.producer_credentials, public.finding_cases, public.risk_score_snapshots,
  public.operator_identities, public.tenant_operator_memberships,
  public.tenant_operator_role_grants, public.incidents,
  public.incident_case_links, public.incident_events
TO sentinelx_api;
-- Outbox INSERT uses ORM RETURNING for the generated ID and created_at only.
GRANT SELECT (id, created_at) ON TABLE public.outbox_records TO sentinelx_api;

-- Event persistence creates a conversation projection with INSERT ... ON
-- CONFLICT DO NOTHING before locking/updating its narrow projection columns.
-- The composite tenant/conversation key has no sequence dependency.
GRANT INSERT ON TABLE
  public.voice_events, public.conversations, public.structured_facts, public.outbox_records,
  public.incidents, public.incident_case_links, public.incident_events
TO sentinelx_api;
-- API write paths update only the projection/lifecycle columns listed here.
-- These column grants also satisfy PostgreSQL's UPDATE privilege check for
-- SELECT ... FOR UPDATE on each relation without permitting unrelated columns.
GRANT UPDATE (status, first_sequence_no, last_sequence_no, updated_at)
ON TABLE public.conversations TO sentinelx_api;
GRANT UPDATE (
  status, assignee_operator_id, version,
  first_acknowledged_at, first_investigated_at, updated_at
) ON TABLE public.incidents TO sentinelx_api;
GRANT UPDATE (unlinked_at)
ON TABLE public.incident_case_links TO sentinelx_api;

-- WorkOS session lifecycle: row locking requires UPDATE privilege, so grant it
-- only for columns the API actually changes. There is no session DELETE path.
GRANT SELECT, INSERT ON TABLE public.operator_sessions TO sentinelx_api;
GRANT UPDATE (access_token_encrypted, refresh_token_encrypted, last_seen_at, revoked_at)
ON TABLE public.operator_sessions TO sentinelx_api;

-- Identity and finding lookups use transaction advisory locks, not UPDATE grants.
REVOKE UPDATE ON TABLE public.operator_identities, public.finding_cases FROM sentinelx_api;
REVOKE DELETE ON TABLE public.operator_sessions FROM sentinelx_api;

GRANT USAGE ON SEQUENCE
  public.voice_events_id_seq, public.outbox_records_id_seq,
  public.structured_facts_id_seq, public.incidents_id_seq,
  public.incident_case_links_id_seq, public.incident_events_id_seq
TO sentinelx_api;

\ir postgres-assert-application-acls.sql
