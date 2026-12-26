"""Live checks for dedicated policy/risk admin roles on disposable PostgreSQL."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
import time
import uuid
from threading import Event

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.engine import make_url

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.db.models import (
    Conversation, ConversationEvaluationReplay, FindingOccurrence, RiskGenerationJob, RiskModelApprovalEvent,
    RiskScoreSnapshot, VoiceEvent,
)
from src.findings.service import project_pending_batch as project_findings
from src.policies.registry import activate_policy_version, create_policy_draft
from src.policies.templates import policy_templates
from src.policies.replay import replay_conversation_policy
from src.risk.service import (
    project_pending_batch as project_risk_jobs, record_model_event,
    register_model_version, requeue_model_review_job,
)
from src.risk.locking import lock_risk_model_identity
from test_finding_persistence_postgres import _add_evaluation, isolated_database

POLICY_URL = os.getenv("TEST_POLICY_ADMIN_DATABASE_URL")
RISK_URL = os.getenv("TEST_RISK_ADMIN_DATABASE_URL")
RUNTIME_URL = os.getenv("TEST_RUNTIME_DATABASE_URL")
API_URL = os.getenv("TEST_API_DATABASE_URL")
requires_admin_roles = pytest.mark.skipif(
    not all((POLICY_URL, RISK_URL, RUNTIME_URL)),
    reason=(
        "requires TEST_POLICY_ADMIN_DATABASE_URL, TEST_RISK_ADMIN_DATABASE_URL, and "
        "TEST_RUNTIME_DATABASE_URL targeting the disposable sentinelx_test database"
    ),
)


def _role_sessions(value: str, expected_role: str):
    safe_url = validate_test_database_url(
        value,
        settings.database_url,
        required_database="sentinelx_test",
    )
    if make_url(safe_url).username != expected_role:
        raise ValueError(f"configured integration URL must use {expected_role}")
    engine = create_engine(
        safe_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
    )
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _policy_draft(policy_id: str):
    return policy_templates()[0].model_copy(update={"policy_id": policy_id})


def _assert_replay_lock_privileges(db):
    assert db.execute(text(
        "SELECT session_user, current_user, current_schema(), "
        "has_table_privilege(current_user, 'public.conversations', 'SELECT'), "
        "has_table_privilege(current_user, 'public.conversations', 'UPDATE')"
    )).one() == ("sentinelx_runtime", "sentinelx_runtime", "public", True, False)
    writable = db.scalars(text("""
        SELECT attname FROM pg_catalog.pg_attribute
        WHERE attrelid = 'public.conversations'::regclass AND attnum > 0 AND NOT attisdropped
          AND has_column_privilege(current_user, attrelid, attnum, 'UPDATE')
    """)).all()
    assert writable == ["updated_at"]


@pytest.mark.skipif(not RUNTIME_URL, reason="requires TEST_RUNTIME_DATABASE_URL for sentinelx_test")
def test_runtime_effective_ingestion_incident_and_replay_privileges():
    """Check the actual public ACLs without seeding data or applying grants."""
    engine, sessions = _role_sessions(RUNTIME_URL, "sentinelx_runtime")
    try:
        with sessions.begin() as db:
            db.execute(text("SET TRANSACTION READ ONLY"))
            _assert_replay_lock_privileges(db)
            incidents = {"incidents", "incident_case_links", "incident_events"}
            api_serial_tables = incidents | {"voice_events", "structured_facts", "outbox_records"}
            denied = {
                "INSERT": api_serial_tables | {"conversations"},
                "UPDATE": incidents | {"voice_events", "structured_facts"},
                "SELECT": incidents | {
                    "policy_identities", "operator_identities", "tenant_operator_memberships",
                    "tenant_operator_role_grants", "operator_access_events",
                    "incident_service_identities", "tenant_incident_service_grants",
                },
            }
            for privilege, tables in denied.items():
                for table in tables:
                    privileges = db.execute(text("""
                        SELECT has_table_privilege(current_user, :relation, :privilege),
                               has_any_column_privilege(current_user, :relation, :privilege)
                    """), {"relation": f"public.{table}", "privilege": privilege}).one()
                    assert privileges == (False, False), (table, privilege)
            for table in api_serial_tables:
                assert db.scalar(text("""
                    SELECT has_sequence_privilege(current_user, :sequence, 'USAGE, SELECT, UPDATE')
                """), {"sequence": f"public.{table}_id_seq"}) is False, table

            worker_serial_tables = {
                "processing_receipts", "evaluation_runs", "consumer_dead_letters", "finding_cases",
                "finding_case_events", "finding_generation_jobs", "risk_score_snapshots", "risk_generation_jobs",
            }
            for table in worker_serial_tables:
                assert db.scalar(text(
                    "SELECT has_sequence_privilege(current_user, :sequence, 'USAGE')"
                ), {"sequence": f"public.{table}_id_seq"}) is True, table
            inserts = worker_serial_tables | {
                "conversation_evaluation_replays", "conversation_evaluation_replay_facts", "finding_occurrences",
            }
            required = {
                "SELECT": inserts | {
                    "voice_events", "structured_facts", "producer_credentials", "policy_versions",
                    "risk_model_versions", "risk_model_approval_events", "outbox_records",
                },
                "INSERT": inserts,
                "UPDATE": {
                    "outbox_records", "processing_receipts", "consumer_dead_letters",
                    "finding_cases", "finding_generation_jobs", "risk_generation_jobs",
                },
            }
            for privilege, tables in required.items():
                for table in tables:
                    assert db.scalar(text(
                        "SELECT has_table_privilege(current_user, :relation, :privilege)"
                    ), {"relation": f"public.{table}", "privilege": privilege}) is True, (table, privilege)
    finally:
        engine.dispose()


@requires_admin_roles
def test_policy_admin_can_create_and_activate_but_runtime_cannot_insert():
    policy_engine, policy_sessions = _role_sessions(POLICY_URL, "sentinelx_policy_admin")
    runtime_engine, runtime_sessions = _role_sessions(RUNTIME_URL, "sentinelx_runtime")
    tenant_id = f"stage3-policy-{uuid.uuid4().hex}"
    policy_id = f"stage3-policy-{uuid.uuid4().hex}"
    try:
        with policy_sessions.begin() as db:
            draft = create_policy_draft(
                db, tenant_id=tenant_id, owner_id="stage3-test-owner",
                draft=_policy_draft(policy_id),
            )
            active = activate_policy_version(
                db,
                tenant_id=tenant_id,
                policy_id=policy_id,
                version=draft.version,
                approved_by="stage3-test-reviewer",
                approval_reference=f"stage3-{uuid.uuid4().hex}",
                approved_at=datetime.now(timezone.utc),
            )
        assert active.status.value == "active"

        with runtime_sessions() as db:
            with pytest.raises(DBAPIError):
                with db.begin():
                    create_policy_draft(
                        db, tenant_id=tenant_id, owner_id="runtime-must-not-write",
                        draft=_policy_draft(f"{policy_id}-runtime"),
                    )
            db.rollback()
    finally:
        policy_engine.dispose()
        runtime_engine.dispose()


@requires_admin_roles
@pytest.mark.skipif(not API_URL, reason="requires TEST_API_DATABASE_URL for replay fixture ingestion")
def test_runtime_replay_reads_policy_with_select_only_access():
    """Replay must work with runtime's intended SELECT-only policy access."""
    policy_engine, policy_sessions = _role_sessions(POLICY_URL, "sentinelx_policy_admin")
    runtime_engine, runtime_sessions = _role_sessions(RUNTIME_URL, "sentinelx_runtime")
    tenant_id = f"stage3-replay-{uuid.uuid4().hex}"
    policy_id = f"stage3-replay-{uuid.uuid4().hex}"
    conversation_id = f"conversation-{uuid.uuid4().hex}"
    event_id = f"event-{uuid.uuid4().hex}"
    api_engine = None
    try:
        api_engine, api_sessions = _role_sessions(API_URL, "sentinelx_api")
        with policy_sessions.begin() as db:
            draft = create_policy_draft(
                db, tenant_id=tenant_id, owner_id="stage3-test-owner",
                draft=_policy_draft(policy_id),
            )
            active = activate_policy_version(
                db, tenant_id=tenant_id, policy_id=policy_id, version=draft.version,
                approved_by="stage3-test-reviewer",
                approval_reference=f"stage3-{uuid.uuid4().hex}",
                approved_at=datetime.now(timezone.utc),
            )

        with api_sessions.begin() as db:
            assert db.execute(text("SELECT session_user, current_user, current_schema()")).one() == (
                "sentinelx_api", "sentinelx_api", "public",
            )
            db.add(Conversation(
                tenant_id=tenant_id, conversation_id=conversation_id, status="active",
                first_sequence_no=1, last_sequence_no=1,
            ))
            db.add(VoiceEvent(
                event_id=event_id, schema_version=1, event_type="transcript.segment",
                tenant_id=tenant_id, conversation_id=conversation_id, agent_id="stage3-agent",
                sequence_no=1, speaker="agent", text="stage3 replay evidence",
                occurred_at=datetime.now(timezone.utc),
            ))

        with runtime_sessions() as db:
            _assert_replay_lock_privileges(db)
            privileges = db.execute(text(
                "SELECT has_table_privilege(current_user, 'public.policy_versions', 'SELECT'), "
                "has_table_privilege(current_user, 'public.policy_versions', 'UPDATE'), "
                "has_column_privilege(current_user, 'public.policy_versions', 'status', 'UPDATE')"
            )).one()
            assert privileges == (True, False, False)

        with runtime_sessions() as db:
            result = replay_conversation_policy(
                db, tenant_id=tenant_id, conversation_id=conversation_id,
                policy_id=policy_id, policy_version=active.version,
                boundary_sequence_no=1, boundary_event_id=event_id,
            )
            assert result.status == "accepted"

        with runtime_sessions() as db:
            persisted = db.scalar(select(ConversationEvaluationReplay).where(
                ConversationEvaluationReplay.tenant_id == tenant_id,
                ConversationEvaluationReplay.conversation_id == conversation_id,
            ))
            assert persisted is not None
            assert persisted.policy_version == active.version
    finally:
        if api_engine is not None:
            api_engine.dispose()
        policy_engine.dispose()
        runtime_engine.dispose()


@requires_admin_roles
def test_risk_admin_can_register_and_audit_approval_but_runtime_cannot_write():
    risk_engine, risk_sessions = _role_sessions(RISK_URL, "sentinelx_risk_admin")
    runtime_engine, runtime_sessions = _role_sessions(RUNTIME_URL, "sentinelx_runtime")
    model_id = f"stage3-risk-{uuid.uuid4().hex}"
    definition = {"severity_mapping": {"low": 5, "medium": 20, "high": 60, "critical": 95}}
    try:
        with risk_sessions.begin() as db:
            register_model_version(
                db, model_scope="platform", model_scope_id="platform", model_id=model_id,
                model_version=1, scoring_contract_version=1, definition=definition,
            )
            approval = record_model_event(
                db, model_scope="platform", model_scope_id="platform", model_id=model_id,
                model_version=1, event_type="approved", actor_id="stage3-reviewer",
                approval_reference=f"stage3-{uuid.uuid4().hex}",
            )
            assert approval.event_type == "approved"
            approval_id = approval.id

        with risk_sessions() as db:
            persisted = db.scalar(
                select(RiskModelApprovalEvent).where(RiskModelApprovalEvent.id == approval_id)
            )
            assert persisted is not None and persisted.event_type == "approved"

        runtime_model_id = f"{model_id}-runtime"
        with runtime_sessions() as db:
            with pytest.raises(DBAPIError):
                with db.begin():
                    register_model_version(
                        db, model_scope="platform", model_scope_id="platform",
                        model_id=runtime_model_id, model_version=1,
                        scoring_contract_version=1, definition=definition,
                    )
            db.rollback()
    finally:
        risk_engine.dispose()
        runtime_engine.dispose()


@requires_admin_roles
def test_runtime_requeue_and_risk_admin_revocation_serialize_in_isolated_schema(monkeypatch):
    """Exercise the race using admin-only setup and the dedicated operational roles."""
    if not os.getenv("TEST_DATABASE_URL"):
        pytest.skip("requires TEST_DATABASE_URL targeting disposable sentinelx_test")
    admin_url = validate_test_database_url(
        os.getenv("TEST_DATABASE_URL"), settings.database_url,
        required_database="sentinelx_test",
    )
    risk_url = validate_test_database_url(RISK_URL, settings.database_url, required_database="sentinelx_test")
    runtime_url = validate_test_database_url(RUNTIME_URL, settings.database_url, required_database="sentinelx_test")
    allowed_hosts = {"localhost", "127.0.0.1", "::1", "postgres"}
    if any(make_url(url).host not in allowed_hosts for url in (admin_url, risk_url, runtime_url)):
        pytest.fail("all PostgreSQL integration URLs must target the local disposable test service")
    if make_url(risk_url).username != "sentinelx_risk_admin":
        pytest.fail("TEST_RISK_ADMIN_DATABASE_URL must use sentinelx_risk_admin")
    if make_url(runtime_url).username != "sentinelx_runtime":
        pytest.fail("TEST_RUNTIME_DATABASE_URL must use sentinelx_runtime")

    with isolated_database() as (admin_sessions, admin_engine, schema, _admin_setup_engine):
        risk_engine, risk_sessions = _role_sessions(RISK_URL, "sentinelx_risk_admin")
        install_test_search_path(risk_engine, schema)
        runtime_engine = create_engine(
            runtime_url, pool_pre_ping=True,
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000 -c lock_timeout=5000"},
        )
        install_test_search_path(runtime_engine, schema)
        runtime_sessions = sessionmaker(bind=runtime_engine, autoflush=False, autocommit=False)
        model_id = f"role-race-{uuid.uuid4().hex}"
        monkeypatch.setattr(settings, "risk_model_scope", "platform")
        monkeypatch.setattr(settings, "risk_model_scope_id", "platform")
        monkeypatch.setattr(settings, "risk_model_id", model_id)
        monkeypatch.setattr(settings, "risk_model_version", 1)
        qschema = f'"{schema}"'
        try:
            with admin_engine.begin() as conn:
                conn.execute(text(f"GRANT USAGE ON SCHEMA {qschema} TO sentinelx_runtime, sentinelx_risk_admin"))
                role_grants = {
                    "sentinelx_risk_admin": {
                        "risk_model_versions": "SELECT, INSERT",
                        "risk_model_approval_events": "SELECT, INSERT",
                    },
                    "sentinelx_runtime": {
                        "evaluation_runs": "SELECT",
                        "voice_events": "SELECT",
                        "policy_versions": "SELECT",
                        "finding_generation_jobs": "SELECT, INSERT, UPDATE",
                        "finding_cases": "SELECT",
                        "finding_occurrences": "SELECT",
                        "risk_model_versions": "SELECT",
                        "risk_model_approval_events": "SELECT",
                        "risk_generation_jobs": "SELECT, INSERT, UPDATE",
                        "risk_score_snapshots": "SELECT",
                    },
                }
                for role, grants in role_grants.items():
                    for table, privileges in grants.items():
                        conn.execute(text(
                            f"GRANT {privileges} ON TABLE {qschema}.{table} TO {role}"
                        ))
                conn.execute(text(
                    f"GRANT USAGE ON SEQUENCE {qschema}.risk_model_approval_events_id_seq "
                    "TO sentinelx_risk_admin"
                ))
                conn.execute(text(
                    f"GRANT USAGE ON SEQUENCE {qschema}.risk_generation_jobs_id_seq "
                    "TO sentinelx_runtime"
                ))

            definition = {"severity_mapping": {"low": 5, "medium": 20, "high": 60, "critical": 95}}
            with risk_sessions.begin() as db:
                register_model_version(
                    db, model_scope="platform", model_scope_id="platform", model_id=model_id,
                    model_version=1, scoring_contract_version=1, definition=definition,
                )
            with admin_sessions.begin() as db:
                source = _add_evaluation(
                    db, event_id=f"role-race-event-{uuid.uuid4().hex}", sequence_no=1,
                )
                source_id = source.id
            # The configured model exists but is not approved, so finding projection
            # creates a durable mapping_review job without producing a risk snapshot.
            assert project_findings(session_factory=admin_sessions, batch_size=10) == (1, 0)
            with admin_sessions() as db:
                occurrence = db.scalar(select(FindingOccurrence).where(
                    FindingOccurrence.source_key == str(source_id),
                ))
                assert occurrence is not None
                old_job = db.scalar(select(RiskGenerationJob).where(
                    RiskGenerationJob.occurrence_id == occurrence.occurrence_id,
                ))
                assert old_job is not None and old_job.status == "mapping_review"
                old_job_id = old_job.id

            with runtime_sessions() as db:
                allowed = db.execute(text(
                    "SELECT has_table_privilege(current_user, :model, 'INSERT'), "
                    "has_table_privilege(current_user, :events, 'UPDATE'), "
                    "has_table_privilege(current_user, :events, 'DELETE'), "
                    "has_schema_privilege(current_user, :schema, 'CREATE')"
                ), {"model": f"{schema}.risk_model_versions",
                    "events": f"{schema}.risk_model_approval_events", "schema": schema}).one()
                assert allowed == (False, False, False, False)
            with risk_sessions() as db:
                allowed = db.execute(text(
                    "SELECT has_table_privilege(current_user, :model, 'UPDATE'), "
                    "has_table_privilege(current_user, :model, 'DELETE'), "
                    "has_table_privilege(current_user, :events, 'UPDATE'), "
                    "has_table_privilege(current_user, :events, 'DELETE'), "
                    "has_schema_privilege(current_user, :schema, 'CREATE')"
                ), {"model": f"{schema}.risk_model_versions",
                    "events": f"{schema}.risk_model_approval_events", "schema": schema}).one()
                assert allowed == (False, False, False, False, False)

            with risk_sessions.begin() as db:
                approval = record_model_event(
                    db, model_scope="platform", model_scope_id="platform", model_id=model_id,
                    model_version=1, event_type="approved", actor_id="test-operator",
                    approval_reference="approval before race",
                )
                approval_id = approval.id

            lock_acquired, permit_commit, revoker_started = Event(), Event(), Event()
            revoker_pid: dict[str, int] = {}

            def requeue_transaction():
                with runtime_sessions.begin() as db:
                    job = db.get(RiskGenerationJob, old_job_id)
                    lock_risk_model_identity(db, "platform", "platform", model_id, 1)
                    lock_acquired.set()
                    if not permit_commit.wait(timeout=10):
                        raise TimeoutError("test did not release runtime requeue transaction")
                    return requeue_model_review_job(db, job.id).id

            def revoke_transaction():
                if not lock_acquired.wait(timeout=10):
                    raise TimeoutError("runtime did not acquire model lifecycle lock")
                with risk_sessions.begin() as db:
                    revoker_pid["pid"] = db.scalar(select(func.pg_backend_pid()))
                    revoker_started.set()
                    event = record_model_event(
                        db, model_scope="platform", model_scope_id="platform", model_id=model_id,
                        model_version=1, event_type="revoked", actor_id="test-operator",
                        approval_reference="revocation racing requeue",
                    )
                    return event.event_type

            with ThreadPoolExecutor(max_workers=2) as pool:
                requeue_future = pool.submit(requeue_transaction)
                revoke_future = pool.submit(revoke_transaction)
                try:
                    assert revoker_started.wait(timeout=10)
                    deadline = time.monotonic() + 5
                    advisory_wait = False
                    while time.monotonic() < deadline:
                        with risk_sessions() as observer:
                            state = observer.execute(text(
                                "SELECT wait_event_type, wait_event FROM pg_stat_activity WHERE pid=:pid"
                            ), {"pid": revoker_pid["pid"]}).one_or_none()
                        if state and state.wait_event_type == "Lock" and state.wait_event == "advisory":
                            advisory_wait = True
                            break
                        time.sleep(0.01)
                    assert advisory_wait, "risk admin did not wait on runtime's shared advisory lock"
                finally:
                    permit_commit.set()
                new_job_id = requeue_future.result(timeout=10)
                assert revoke_future.result(timeout=10) == "revoked"

            with runtime_sessions() as db:
                new_job = db.get(RiskGenerationJob, new_job_id)
                assert new_job.approval_event_id == approval_id
                assert new_job.status == "pending"
            assert project_risk_jobs(session_factory=runtime_sessions, batch_size=10) == (1, 0)
            with runtime_sessions() as db:
                new_job = db.get(RiskGenerationJob, new_job_id)
                assert new_job.status == "mapping_review"
                assert new_job.last_error_code == "model_revoked"
                assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot)) == 0

            with pytest.raises(DBAPIError):
                with runtime_sessions.begin() as db:
                    db.execute(text(f"INSERT INTO {qschema}.risk_model_versions "
                        "(model_scope, model_scope_id, model_id, model_version, scoring_contract_version, "
                        "definition, definition_fingerprint) VALUES "
                        "('platform','platform','runtime-denied',1,1,'{}','" + "a" * 64 + "')"))
            with pytest.raises(DBAPIError):
                with risk_sessions.begin() as db:
                    db.execute(text(f"UPDATE {qschema}.risk_model_versions SET model_id=model_id WHERE model_id=:id"),
                               {"id": model_id})
            with pytest.raises(DBAPIError):
                with risk_sessions.begin() as db:
                    db.execute(text(f"DELETE FROM {qschema}.risk_model_approval_events WHERE id=:id"),
                               {"id": approval_id})
            with pytest.raises(DBAPIError):
                with risk_sessions.begin() as db:
                    db.execute(text(f"DELETE FROM {qschema}.risk_model_versions WHERE model_id=:id"),
                               {"id": model_id})
            with pytest.raises(DBAPIError):
                with risk_sessions.begin() as db:
                    db.execute(text(f"UPDATE {qschema}.risk_model_approval_events SET actor_id=actor_id WHERE id=:id"),
                               {"id": approval_id})
            with pytest.raises(DBAPIError):
                with runtime_sessions.begin() as db:
                    db.execute(text(f"INSERT INTO {qschema}.risk_model_approval_events "
                        "(model_scope, model_scope_id, model_id, model_version, event_sequence, "
                        "event_type, actor_id, approval_reference) VALUES "
                        "('platform','platform','runtime-denied',1,1,'approved','test','test')"))
        finally:
            runtime_engine.dispose()
            risk_engine.dispose()
