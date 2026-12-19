"""Alembic-installed finding persistence and concurrency checks."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import os
import uuid
from datetime import datetime, timezone
from threading import Barrier, Event, Thread
import time

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.engine import make_url

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.db.models import (
    Conversation,
    ConversationEvaluationReplay,
    EvaluationRun,
    FindingCase,
    FindingCaseEvent,
    FindingGenerationJob,
    FindingOccurrence,
    OutboxRecord,
    PolicyVersion,
    ProcessingReceipt,
    VoiceEvent,
)
from src.findings.service import (
    enqueue_conversation_replay,
    enqueue_evaluation_run,
    project_finding_job,
    project_pending_batch,
)
from src.policies.registry import create_policy_draft
from src.policies.templates import policy_templates
from src.schemas.events import make_evidence_reference

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
MIGRATION_DATABASE_URL = os.getenv("MIGRATION_DATABASE_URL")
TEST_RUNTIME_DATABASE_URL = os.getenv("TEST_RUNTIME_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL or not MIGRATION_DATABASE_URL,
    reason=(
        "requires TEST_DATABASE_URL and MIGRATION_DATABASE_URL using "
        "sentinelx_migrator, targeting disposable sentinelx_test"
    ),
)
NOW = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
TENANT = "finding-tenant"
CONVERSATION = "finding-conversation"
POLICY_ID = "finding-policy"


def _upgrade_in_schema(admin_engine, schema, target_revision):
    migration_url = validate_test_database_url(
        MIGRATION_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
    )
    if make_url(migration_url).username != "sentinelx_migrator":
        pytest.fail("MIGRATION_DATABASE_URL must use sentinelx_migrator")

    migration_engine = create_engine(
        migration_url,
        connect_args={
            "connect_timeout": 5,
            "options": (
                f"-c search_path={schema} "
                "-c statement_timeout=20000 -c lock_timeout=5000"
            ),
        },
    )
    try:
        install_test_search_path(migration_engine, schema)
        with admin_engine.begin() as admin_connection:
            admin_connection.execute(
                text(f'GRANT USAGE, CREATE ON SCHEMA "{schema}" TO sentinelx_migrator')
            )
        try:
            with migration_engine.connect() as migration_connection:
                assert migration_connection.scalar(text("SELECT current_user")) == "sentinelx_migrator"
                assert migration_connection.scalar(text("SELECT current_schema()")) == schema
                # Finish the identity/schema-read transaction before Alembic
                # takes ownership of the migration transaction.
                migration_connection.commit()
                cfg = Config("alembic.ini")
                cfg.attributes["connection"] = migration_connection
                command.upgrade(cfg, target_revision)
                migration_connection.commit()
        finally:
            with admin_engine.begin() as admin_connection:
                admin_connection.execute(
                    text(f'REVOKE CREATE ON SCHEMA "{schema}" FROM sentinelx_migrator')
                )
    finally:
        migration_engine.dispose()


@contextmanager
def isolated_database(target_revision="head"):
    database_url = validate_test_database_url(
        TEST_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
    )
    admin = create_engine(database_url, connect_args={"connect_timeout": 5})
    schema = f"sentinelx_findings_{uuid.uuid4().hex}"
    engine = None
    created = False
    try:
        with admin.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        engine = create_engine(
            database_url,
            pool_size=8,
            max_overflow=0,
            connect_args={
                "connect_timeout": 5,
                "options": f"-c search_path={schema} -c statement_timeout=20000 -c lock_timeout=5000",
            },
        )
        install_test_search_path(engine, schema)
        _upgrade_in_schema(admin, schema, target_revision)
        yield sessionmaker(bind=engine, expire_on_commit=False), engine, schema, admin
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            with admin.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture
def finding_sessions():
    with isolated_database() as (sessions, _engine, _schema, _admin_engine):
        yield sessions


def _ensure_conversation(db):
    if db.get(Conversation, (TENANT, CONVERSATION)) is None:
        db.add(Conversation(
            tenant_id=TENANT,
            conversation_id=CONVERSATION,
            status="active",
            first_sequence_no=1,
            last_sequence_no=1,
        ))
        db.flush()


def _ensure_policy(db, version=1, tenant_id=TENANT, policy_id=POLICY_ID):
    current = db.get(PolicyVersion, (tenant_id, policy_id, version))
    if current is not None:
        return current
    draft = policy_templates()[0].model_copy(update={"policy_id": policy_id})
    for _ in range(version):
        definition = create_policy_draft(db, tenant_id=tenant_id, owner_id="owner", draft=draft)
    return db.get(PolicyVersion, (tenant_id, policy_id, definition.version))


def _add_event(db, event_id, sequence_no, *, tenant_id=TENANT, conversation_id=CONVERSATION, body=None):
    body = body or f"event body {event_id}"
    _ensure_conversation(db)
    event = VoiceEvent(
        event_id=event_id,
        schema_version=1,
        event_type="transcript.segment",
        tenant_id=tenant_id,
        conversation_id=conversation_id,
        agent_id="agent",
        sequence_no=sequence_no,
        speaker="agent",
        text=body,
        occurred_at=NOW,
        received_at=NOW,
    )
    db.add(event)
    db.add(OutboxRecord(event_id=event_id, payload={"event_id": event_id}))
    db.flush()
    return event


def _add_evaluation(
    db,
    *,
    event_id,
    sequence_no,
    outcome="violation",
    reason_code="required_prior_fact_missing",
    run_number=1,
    policy_version=1,
    evidence=True,
    tenant_id=TENANT,
    conversation_id=CONVERSATION,
    policy_id=POLICY_ID,
    queue=True,
    status=None,
):
    event = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == event_id))
    if event is None:
        event = _add_event(db, event_id, sequence_no, tenant_id=tenant_id, conversation_id=conversation_id)
    _ensure_policy(db, policy_version, tenant_id, policy_id)
    if db.scalar(select(ProcessingReceipt.id).where(ProcessingReceipt.event_id == event_id)) is None:
        db.add(ProcessingReceipt(
            event_id=event_id,
            tenant_id=tenant_id,
            conversation_id=conversation_id,
            sequence_no=sequence_no,
            first_stream_message_id=f"{sequence_no}-0",
            payload_sha256=hashlib.sha256(event_id.encode()).hexdigest(),
            status="processed",
            evaluation_status="evaluated",
            first_processed_at=NOW,
            last_processed_at=NOW,
            attempt_count=1,
        ))
    db.flush()
    refs = [make_evidence_reference(event.event_id, event.sequence_no, event.text).model_dump(mode="json")] if evidence else []
    outcome_value = outcome
    result = {
        "tenant_id": tenant_id,
        "conversation_id": conversation_id,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "outcome": outcome_value,
        "severity": "critical",
        "explanation": "deterministic test outcome",
        "evidence": refs,
        "evaluated_at": NOW.isoformat(),
        "reason_code": reason_code,
    }
    row = EvaluationRun(
        event_id=event_id,
        tenant_id=tenant_id,
        conversation_id=conversation_id,
        policy_id=policy_id,
        policy_version=policy_version,
        run_number=run_number,
        status=status or ("pending_evidence" if outcome == "inconclusive" else "completed"),
        outcome=outcome,
        reason_code=reason_code,
        result=result if outcome is not None else None,
        error_class="ValueError" if status == "failed" else None,
        error_detail="test evaluator failure" if status == "failed" else None,
        evaluated_at=NOW,
    )
    db.add(row)
    db.flush()
    if queue:
        enqueue_evaluation_run(db, row)
    return row


def _add_replay(
    db, *, replay_id, event_id, outcome="violation",
    reason_code="required_prior_fact_missing", queue=True,
):
    event = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == event_id))
    assert event is not None
    policy = _ensure_policy(db)
    reference = make_evidence_reference(event.event_id, event.sequence_no, event.text).model_dump(mode="json")
    evaluation = {
        "tenant_id": TENANT,
        "conversation_id": CONVERSATION,
        "policy_id": POLICY_ID,
        "policy_version": policy.version,
        "outcome": outcome,
        "severity": "critical",
        "explanation": "deterministic replay result",
        "evidence": [reference],
        "evaluated_at": NOW.isoformat(),
        "reason_code": reason_code,
    }
    row = ConversationEvaluationReplay(
        replay_id=replay_id,
        tenant_id=TENANT,
        conversation_id=CONVERSATION,
        policy_id=POLICY_ID,
        policy_version=policy.version,
        mapping_version=1,
        input_facts_fingerprint=hashlib.sha256(b"facts").hexdigest(),
        evidence_fingerprint=hashlib.sha256(event.text.encode()).hexdigest(),
        boundary_sequence_no=event.sequence_no,
        boundary_event_id=event.event_id,
        completeness_status="complete_relative_to_boundary",
        outcome=outcome,
        mapping_audit=[],
        result={"evaluation": evaluation, "trust_note": "test", "completeness_note": "test"},
        created_at=NOW,
    )
    db.add(row)
    db.flush()
    if queue:
        enqueue_conversation_replay(db, row)
    return row


def _project_all(sessions):
    completed, failed = project_pending_batch(session_factory=sessions, batch_size=100)
    assert failed == 0
    return completed


def test_current_reason_codes_unknown_violation_and_non_findings(finding_sessions):
    reasons = [
        ("violation", "required_prior_fact_missing", "policy_violation"),
        ("violation", "required_handoff_missing", "policy_violation"),
        ("violation", "future_violation_reason", "policy_violation"),
        ("inconclusive", "sequence_gap", "unresolved_evidence"),
        ("inconclusive", "evidence_incomplete", "unresolved_evidence"),
        ("inconclusive", "conflicting_facts", "unresolved_evidence"),
        ("inconclusive", "event_order_conflict", "unresolved_evidence"),
        ("inconclusive", "future_reason", "unresolved_evidence"),
        ("pass", "prior_requirement_satisfied", None),
        ("pass", "human_handoff_after_trigger", None),
        ("not_applicable", "invariant_not_triggered", None),
    ]
    with finding_sessions.begin() as db:
        _ensure_conversation(db)
        _ensure_policy(db)
        for index, (outcome, reason, _finding_type) in enumerate(reasons, start=1):
            _add_evaluation(
                db,
                event_id=f"mapping-event-{index}",
                sequence_no=index,
                outcome=outcome,
                reason_code=reason,
                evidence=outcome in {"violation", "pass"},
            )
        _add_evaluation(
            db, event_id="failed-evaluation", sequence_no=30, outcome=None,
            reason_code=None, status="failed", queue=True,
        )

    _project_all(finding_sessions)
    with finding_sessions() as db:
        occurrences = db.scalars(select(FindingOccurrence).order_by(FindingOccurrence.source_key)).all()
        assert len(occurrences) == 8
        by_reason = {item.reason_code: item for item in occurrences}
        assert by_reason["future_violation_reason"].finding_type == "policy_violation"
        assert by_reason["future_violation_reason"].outcome == "violation"
        assert by_reason["future_violation_reason"].severity == "critical"
        assert by_reason["future_reason"].finding_type == "unresolved_evidence"
        assert by_reason["future_reason"].reason_code == "future_reason"
        assert db.scalar(select(func.count()).select_from(FindingGenerationJob).where(
            FindingGenerationJob.status == "completed"
        )) == 11
        assert db.scalar(select(func.count()).select_from(EvaluationRun).where(EvaluationRun.status == "failed")) == 1


def test_quarantined_violation_remains_visible_and_case_history_is_atomic(finding_sessions):
    with finding_sessions.begin() as db:
        _add_evaluation(
            db, event_id="quarantined-event", sequence_no=1,
            outcome="violation", reason_code="required_prior_fact_missing", evidence=False,
        )
    _project_all(finding_sessions)
    with finding_sessions() as db:
        occurrence = db.scalar(select(FindingOccurrence))
        assert occurrence is not None
        assert occurrence.outcome == "violation"
        assert occurrence.severity == "critical"
        assert occurrence.evidence_integrity_status == "quarantined"
        assert occurrence.integrity_error_code == "missing_violation_evidence"
        case = db.get(FindingCase, occurrence.case_id)
        assert case.occurrence_count == 1
        assert case.version == 1
        assert [event.event_type for event in db.scalars(
            select(FindingCaseEvent).where(FindingCaseEvent.case_id == case.id).order_by(FindingCaseEvent.id)
        )] == ["case_created", "occurrence_added"]

    with pytest.raises(DBAPIError):
        with finding_sessions.begin() as db:
            db.execute(
                text("UPDATE finding_occurrences SET reason_code='changed' WHERE occurrence_id=:id"),
                {"id": occurrence.occurrence_id},
            )
    with pytest.raises(DBAPIError):
        with finding_sessions.begin() as db:
            db.execute(
                text("DELETE FROM finding_occurrences WHERE occurrence_id=:id"),
                {"id": occurrence.occurrence_id},
            )
    with pytest.raises(DBAPIError):
        with finding_sessions.begin() as db:
            db.execute(text("DELETE FROM finding_case_events WHERE case_id=:id"), {"id": case.id})


def test_idempotency_run_versions_replay_identity_and_case_correlation(finding_sessions):
    with finding_sessions.begin() as db:
        _ensure_conversation(db)
        _ensure_policy(db, version=1)
        _ensure_policy(db, version=2)
        first = _add_evaluation(db, event_id="source-one", sequence_no=1, run_number=1)
        duplicate_run = first
        enqueue_evaluation_run(db, duplicate_run)
        _add_evaluation(db, event_id="source-one", sequence_no=1, run_number=2)
        _add_evaluation(db, event_id="source-two", sequence_no=2, run_number=1, policy_version=2)
        _add_event(db, "replay-boundary", 3)
        replay1 = _add_replay(db, replay_id=hashlib.sha256(b"replay-1").hexdigest(), event_id="replay-boundary")
        enqueue_conversation_replay(db, replay1)
        _add_replay(db, replay_id=hashlib.sha256(b"replay-2").hexdigest(), event_id="replay-boundary")

    _project_all(finding_sessions)
    with finding_sessions() as db:
        occurrences = db.scalars(select(FindingOccurrence)).all()
        assert len(occurrences) == 5
        assert len({row.occurrence_id for row in occurrences}) == 5
        assert {row.source_type for row in occurrences} == {"evaluation_run", "conversation_replay"}
        assert {row.policy_version for row in occurrences} == {1, 2}
        assert db.scalar(select(func.count()).select_from(FindingCase)) == 1
        case = db.scalar(select(FindingCase))
        assert case.occurrence_count == 5
        run_sources = [row for row in occurrences if row.source_type == "evaluation_run"]
        assert len({row.source_key for row in run_sources}) == 3
        assert all(row.evidence_integrity_status == "verified" for row in occurrences)


def test_concurrent_case_creation_and_occurrence_projection(finding_sessions):
    with finding_sessions.begin() as db:
        _ensure_conversation(db)
        _ensure_policy(db)
        first = _add_evaluation(db, event_id="concurrent-one", sequence_no=1)
        second = _add_evaluation(db, event_id="concurrent-two", sequence_no=2)
        first_job = db.scalar(select(FindingGenerationJob).where(FindingGenerationJob.source_key == str(first.id)))
        second_job = db.scalar(select(FindingGenerationJob).where(FindingGenerationJob.source_key == str(second.id)))
        job_ids = [first_job.id, second_job.id]

    barrier = Barrier(2)

    def run_job(job_id):
        with finding_sessions.begin() as db:
            job = db.get(FindingGenerationJob, job_id)
            barrier.wait(timeout=5)
            return project_finding_job(db, job)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(run_job, job_ids))
    assert sorted(results) == ["created", "created"]
    with finding_sessions() as db:
        assert db.scalar(select(func.count()).select_from(FindingCase)) == 1
        assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 2
        case = db.scalar(select(FindingCase))
        assert case.occurrence_count == 2
        assert db.scalar(select(func.count()).select_from(FindingCaseEvent).where(
            FindingCaseEvent.event_type == "occurrence_added"
        )) == 2


def test_concurrent_duplicate_source_projection_is_idempotent(finding_sessions):
    with finding_sessions.begin() as db:
        row = _add_evaluation(db, event_id="same-source", sequence_no=1)
        job = db.scalar(select(FindingGenerationJob).where(
            FindingGenerationJob.evaluation_run_id == row.id
        ))
        job_id = job.id
    barrier = Barrier(2)

    def project():
        with finding_sessions.begin() as db:
            job = db.get(FindingGenerationJob, job_id)
            barrier.wait(timeout=5)
            return project_finding_job(db, job)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _x: project(), range(2)))
    assert sorted(results) == ["created", "duplicate"]
    with finding_sessions() as db:
        assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 1
        assert db.scalar(select(FindingCase.occurrence_count)) == 1
        assert db.scalar(select(func.count()).select_from(FindingCaseEvent).where(
            FindingCaseEvent.event_type == "occurrence_added"
        )) == 1


def test_runtime_role_duplicate_projection_needs_no_finding_case_delete(monkeypatch):
    """Admin prepares an isolated schema; runtime projects without DELETE or DDL."""
    if not TEST_RUNTIME_DATABASE_URL:
        pytest.skip("requires TEST_RUNTIME_DATABASE_URL using sentinelx_runtime on sentinelx_test")
    monkeypatch.setattr(settings, "risk_model_id", None)
    with isolated_database() as (admin_sessions, _engine, schema, admin_engine):
        runtime_url = validate_test_database_url(
            TEST_RUNTIME_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
        )
        if make_url(runtime_url).username != "sentinelx_runtime":
            pytest.fail("TEST_RUNTIME_DATABASE_URL must use sentinelx_runtime")
        quoted_schema = f'"{schema}"'
        runtime_engine = create_engine(
            runtime_url,
            connect_args={
                "connect_timeout": 5,
                "options": f"-c search_path={schema} -c statement_timeout=20000 -c lock_timeout=5000",
            },
        )
        install_test_search_path(runtime_engine, schema)
        runtime_sessions = sessionmaker(bind=runtime_engine, expire_on_commit=False)
        try:
            with admin_engine.begin() as connection:
                connection.execute(text(f"GRANT USAGE ON SCHEMA {quoted_schema} TO sentinelx_runtime"))
                for table, privileges in (
                    ("voice_events", "SELECT"), ("policy_versions", "SELECT"),
                    ("evaluation_runs", "SELECT"),
                    ("finding_generation_jobs", "SELECT, UPDATE"),
                    ("finding_cases", "SELECT, INSERT, UPDATE"),
                    ("finding_occurrences", "SELECT, INSERT"),
                    ("finding_case_events", "SELECT, INSERT"),
                ):
                    connection.execute(text(
                        f"GRANT {privileges} ON TABLE {quoted_schema}.{table} TO sentinelx_runtime"
                    ))
                connection.execute(text(
                    f"GRANT USAGE ON SEQUENCE {quoted_schema}.finding_cases_id_seq, "
                    f"{quoted_schema}.finding_case_events_id_seq TO sentinelx_runtime"
                ))

            with admin_sessions.begin() as db:
                row = _add_evaluation(db, event_id=f"runtime-duplicate-{uuid.uuid4().hex}", sequence_no=1)
                job_id = db.scalar(select(FindingGenerationJob.id).where(
                    FindingGenerationJob.evaluation_run_id == row.id
                ))

            with runtime_sessions() as db:
                has_delete = db.scalar(text(
                    "SELECT has_table_privilege(current_user, :relation, 'DELETE')"
                ), {"relation": f"{schema}.finding_cases"})
                can_create = db.scalar(text(
                    "SELECT has_schema_privilege(current_user, :schema, 'CREATE')"
                ), {"schema": schema})
                assert has_delete is False
                assert can_create is False

            with runtime_sessions.begin() as db:
                job = db.get(FindingGenerationJob, job_id)
                assert project_finding_job(db, job) == "created"
            with runtime_sessions.begin() as db:
                job = db.get(FindingGenerationJob, job_id)
                assert project_finding_job(db, job) == "duplicate"

            with admin_sessions() as db:
                assert db.scalar(select(func.count()).select_from(FindingCase)) == 1
                assert db.scalar(select(FindingCase.occurrence_count)) == 1
                assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 1
        finally:
            runtime_engine.dispose()


def test_skip_locked_projects_an_unlocked_job(finding_sessions):
    with finding_sessions.begin() as db:
        _ensure_conversation(db)
        _ensure_policy(db)
        first = _add_evaluation(db, event_id="locked-first", sequence_no=1)
        second = _add_evaluation(db, event_id="unlocked-second", sequence_no=2)
        first_job = db.scalar(select(FindingGenerationJob).where(
            FindingGenerationJob.evaluation_run_id == first.id
        ))
        second_job = db.scalar(select(FindingGenerationJob).where(
            FindingGenerationJob.evaluation_run_id == second.id
        ))
        first_job_id, second_job_id = first_job.id, second_job.id

    lock_acquired = Event()
    release_lock = Event()

    def hold_first_job_lock():
        with finding_sessions.begin() as db:
            db.scalar(
                select(FindingGenerationJob)
                .where(FindingGenerationJob.id == first_job_id)
                .with_for_update()
            )
            lock_acquired.set()
            assert release_lock.wait(timeout=10)

    holder = Thread(target=hold_first_job_lock)
    holder.start()
    try:
        assert lock_acquired.wait(timeout=5)
        assert project_pending_batch(session_factory=finding_sessions, batch_size=1) == (1, 0)
        with finding_sessions() as db:
            assert db.get(FindingGenerationJob, first_job_id).status == "pending"
            assert db.get(FindingGenerationJob, second_job_id).status == "completed"
    finally:
        release_lock.set()
        holder.join(timeout=5)
    assert not holder.is_alive()


def test_projection_savepoint_failure_does_not_block_remaining_job(finding_sessions, monkeypatch):
    import src.findings.service as finding_service

    with finding_sessions.begin() as db:
        _ensure_conversation(db)
        _ensure_policy(db)
        failed_source = _add_evaluation(db, event_id="savepoint-fail", sequence_no=1)
        successful_source = _add_evaluation(db, event_id="savepoint-ok", sequence_no=2)
        failed_job = db.scalar(select(FindingGenerationJob).where(
            FindingGenerationJob.evaluation_run_id == failed_source.id
        ))
        successful_job = db.scalar(select(FindingGenerationJob).where(
            FindingGenerationJob.evaluation_run_id == successful_source.id
        ))
        failed_job_id, successful_job_id = failed_job.id, successful_job.id

    original_project = finding_service.project_finding_job

    def fail_first(db, job):
        if job.id == failed_job_id:
            raise RuntimeError("injected projection failure")
        return original_project(db, job)

    monkeypatch.setattr(finding_service, "project_finding_job", fail_first)
    assert project_pending_batch(session_factory=finding_sessions, batch_size=2) == (1, 1)
    with finding_sessions() as db:
        failed_job = db.get(FindingGenerationJob, failed_job_id)
        successful_job = db.get(FindingGenerationJob, successful_job_id)
        assert failed_job.status == "pending"
        assert failed_job.attempt_count == 1
        assert failed_job.last_error_code == "projection_failed"
        assert successful_job.status == "completed"
        assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 1
        assert db.scalar(select(func.count()).select_from(FindingCaseEvent).where(
            FindingCaseEvent.event_type == "occurrence_added"
        )) == 1


def test_projector_restart_recovers_pending_jobs(finding_sessions):
    from src.workers.finding_projector import run_worker

    def add_source(event_id, sequence_no):
        with finding_sessions.begin() as db:
            row = _add_evaluation(db, event_id=event_id, sequence_no=sequence_no)
            return db.scalar(select(FindingGenerationJob.id).where(
                FindingGenerationJob.evaluation_run_id == row.id
            ))

    first_job_id = add_source("before-projector-restart", 1)
    first_stop = Event()
    first_worker = Thread(
        target=run_worker,
        args=(first_stop,),
        kwargs={"session_factory": finding_sessions},
    )
    first_worker.start()

    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with finding_sessions() as db:
            if db.get(FindingGenerationJob, first_job_id).status == "completed":
                break
        time.sleep(0.02)
    else:
        first_stop.set()
        first_worker.join(timeout=5)
        pytest.fail("first projector did not complete its pending job")
    first_stop.set()
    first_worker.join(timeout=5)
    assert not first_worker.is_alive()

    second_job_id = add_source("after-projector-restart", 2)
    with finding_sessions() as db:
        assert db.get(FindingGenerationJob, second_job_id).status == "pending"

    second_stop = Event()
    second_worker = Thread(
        target=run_worker,
        args=(second_stop,),
        kwargs={"session_factory": finding_sessions},
    )
    second_worker.start()
    deadline = time.monotonic() + 5
    try:
        while time.monotonic() < deadline:
            with finding_sessions() as db:
                if db.get(FindingGenerationJob, second_job_id).status == "completed":
                    break
            time.sleep(0.02)
        else:
            pytest.fail("restarted projector did not recover the pending job")
    finally:
        second_stop.set()
        second_worker.join(timeout=5)
    assert not second_worker.is_alive()
    with finding_sessions() as db:
        assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 2


def test_cross_tenant_source_relationship_is_rejected(finding_sessions):
    with finding_sessions.begin() as db:
        _ensure_conversation(db)
        _ensure_policy(db)
        _ensure_conversation(db)
        row = _add_evaluation(db, event_id="tenant-source", sequence_no=1)
        _ensure_conversation(db)
        db.add(Conversation(
            tenant_id="other-tenant", conversation_id=CONVERSATION,
            status="active", first_sequence_no=1, last_sequence_no=1,
        ))
        _ensure_policy(db, tenant_id="other-tenant")
        other_case = FindingCase(
            tenant_id="other-tenant", conversation_id=CONVERSATION, policy_id=POLICY_ID,
            finding_type="policy_violation", status="open", occurrence_count=0,
            first_seen_at=NOW, last_seen_at=NOW, version=0,
        )
        db.add(other_case)
        db.flush()
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(FindingOccurrence(
                occurrence_id=hashlib.sha256(b"cross").hexdigest(),
                tenant_id="other-tenant", case_id=other_case.id,
                conversation_id=CONVERSATION, policy_id=POLICY_ID, policy_version=1,
                finding_contract_version=1, finding_type="policy_violation", outcome="violation",
                reason_code="required_prior_fact_missing", severity="critical",
                source_type="evaluation_run", source_key=str(row.id), evaluation_run_id=row.id,
                evidence_references=[], evidence_integrity_status="quarantined",
                integrity_error_code="missing_violation_evidence", integrity_metadata={},
                ))
                db.flush()
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(FindingOccurrence(
                    occurrence_id=hashlib.sha256(b"cross-case").hexdigest(),
                    tenant_id=TENANT, case_id=other_case.id,
                    conversation_id=CONVERSATION, policy_id=POLICY_ID, policy_version=1,
                    finding_contract_version=1, finding_type="policy_violation", outcome="violation",
                    reason_code="required_prior_fact_missing", severity="critical",
                    source_type="evaluation_run", source_key=str(row.id), evaluation_run_id=row.id,
                    evidence_references=[], evidence_integrity_status="quarantined",
                    integrity_error_code="missing_violation_evidence", integrity_metadata={},
                ))
                db.flush()


def test_projection_transaction_rollback_keeps_job_pending(finding_sessions):
    with finding_sessions.begin() as db:
        _add_evaluation(db, event_id="rollback-source", sequence_no=1)
    with pytest.raises(RuntimeError, match="force rollback"):
        with finding_sessions.begin() as db:
            job = db.scalar(select(FindingGenerationJob).where(FindingGenerationJob.status == "pending"))
            project_finding_job(db, job)
            raise RuntimeError("force rollback")
    with finding_sessions() as db:
        assert db.scalar(select(func.count()).select_from(FindingOccurrence)) == 0
        assert db.scalar(select(func.count()).select_from(FindingCase)) == 0
        assert db.scalar(select(func.count()).select_from(FindingCaseEvent)) == 0
        assert db.scalar(select(func.count()).select_from(FindingGenerationJob).where(
            FindingGenerationJob.status == "pending"
        )) == 1


def test_migration_backfills_populated_evaluation_and_replay_sources():
    with isolated_database("0008_fact_evaluation_replay") as (
        sessions, _engine, schema, admin_engine,
    ):
        with sessions.begin() as db:
            _ensure_conversation(db)
            _ensure_policy(db)
            run = _add_evaluation(db, event_id="pre-migration-event", sequence_no=1, queue=False)
            _add_event(db, "pre-migration-boundary", 2)
            _add_replay(
                db, replay_id=hashlib.sha256(b"pre-replay").hexdigest(),
                event_id="pre-migration-boundary", queue=False,
            )
        _upgrade_in_schema(admin_engine, schema, "head")
        with sessions() as db:
            assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 1
            assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay)) == 1
            jobs = {(job.source_type, job.source_key) for job in db.scalars(select(FindingGenerationJob))}
            assert jobs == {
                ("evaluation_run", str(run.id)),
                ("conversation_replay", hashlib.sha256(b"pre-replay").hexdigest()),
            }


def test_unknown_outcome_creates_durable_mapping_review(finding_sessions, monkeypatch):
    import src.findings.service as finding_service

    job = FindingGenerationJob(
        id=1, source_type="evaluation_run", source_key="1", tenant_id=TENANT,
        evaluation_run_id=1, replay_id=None, status="pending", attempt_count=0,
        last_error_metadata={},
    )
    monkeypatch.setattr(
        finding_service,
        "_read_source",
        lambda _db, _job: ({
            "tenant_id": TENANT,
            "conversation_id": CONVERSATION,
            "policy_id": POLICY_ID,
            "policy_version": 1,
            "outcome": "future_outcome",
            "status": "completed",
            "reason_code": "future_reason",
            "result": {"outcome": "future_outcome"},
            "severity": "critical",
            "evidence": [],
            "occurred_at": NOW,
        }, None),
    )
    assert finding_service.project_finding_job(object(), job) == "mapping_review"
    assert job.status == "mapping_review"
    assert job.last_error_code == "unknown_evaluation_outcome"
    assert job.last_error_metadata == {"observed_outcome": "future_outcome"}
