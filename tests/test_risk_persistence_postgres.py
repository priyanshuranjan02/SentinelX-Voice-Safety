"""Live PostgreSQL risk-model, tenant, immutability, and worker tests."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
import os
import time

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from test_finding_persistence_postgres import isolated_database, _add_evaluation
from src.core.config import settings
from src.db.models import (
    FindingCase, FindingOccurrence, RiskGenerationJob, RiskModelApprovalEvent,
    RiskModelVersion, RiskScoreSnapshot,
)
from src.findings.service import project_pending_batch as project_findings
from src.risk.service import (
    _enqueue_case_job, project_pending_batch, project_risk_job, record_model_event,
    register_model_version, requeue_model_review_job,
)

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL"),
    reason="requires TEST_DATABASE_URL targeting disposable sentinelx_test",
)

MODEL_ID = "risk-test-model"
MODEL_DEF = {
    "severity_mapping": {"low": 10, "medium": 30, "high": 60, "critical": 90},
    "score_bands": {"low": [0, 24], "medium": [25, 49], "high": [50, 74], "critical": [75, 100]},
    "priority_ordering": None,
}


@pytest.fixture
def risk_sessions():
    with isolated_database() as state:
        yield state[0]


def _select_model(monkeypatch, *, model_id=MODEL_ID, version=1):
    monkeypatch.setattr(settings, "risk_model_scope", "platform")
    monkeypatch.setattr(settings, "risk_model_scope_id", "platform")
    monkeypatch.setattr(settings, "risk_model_id", model_id)
    monkeypatch.setattr(settings, "risk_model_version", version)


def _register_model(db, *, model_id=MODEL_ID, version=1, approve=True, definition=MODEL_DEF):
    register_model_version(
        db, model_scope="platform", model_scope_id="platform", model_id=model_id,
        model_version=version, scoring_contract_version=1, definition=definition,
    )
    if approve:
        return record_model_event(
            db, model_scope="platform", model_scope_id="platform", model_id=model_id,
            model_version=version, event_type="approved", actor_id="test-operator",
            approval_reference="test-only approval",
        )
    return None


def _create_occurrence(sessions, *, event_id="risk-event-1", sequence_no=1, evidence=True):
    with sessions.begin() as db:
        row = _add_evaluation(db, event_id=event_id, sequence_no=sequence_no, evidence=evidence)
    project_findings(session_factory=sessions, batch_size=10)
    with sessions() as db:
        return db.scalar(select(FindingOccurrence).where(FindingOccurrence.source_key == str(row.id)))


def _assert_projected(sessions):
    result = project_pending_batch(session_factory=sessions, batch_size=10)
    with sessions() as db:
        jobs = [(row.status, row.last_error_code, row.last_error_metadata)
                for row in db.scalars(select(RiskGenerationJob))]
    assert result == (1, 0), (result, jobs)


def test_approved_model_scoring_and_case_snapshot_are_persisted(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
    occurrence = _create_occurrence(risk_sessions)
    assert occurrence is not None

    _assert_projected(risk_sessions)
    _assert_projected(risk_sessions)
    with risk_sessions() as db:
        occurrence_snapshot = db.scalar(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        ))
        case_snapshot = db.scalar(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.case_id == occurrence.case_id
        ))
        assert occurrence_snapshot.score == 90
        assert occurrence_snapshot.finding_tier == "confirmed_violation"
        assert occurrence_snapshot.score_band == "critical"
        assert case_snapshot.tier_breakdown["confirmed_violation"]["max_score"] == 90
        assert case_snapshot.active_priority_status == "selected"


def test_unknown_model_is_diagnostic_without_snapshot_or_invalid_fk(risk_sessions, monkeypatch):
    _select_model(monkeypatch, model_id="does-not-exist", version=7)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-unknown-model")
    with risk_sessions() as db:
        job = db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.occurrence_id == occurrence.occurrence_id
        ))
        assert job.status == "mapping_review"
        assert job.last_error_code == "unknown_model_version"
        assert job.resolved_model_scope is None
        assert job.model_id == "does-not-exist" and job.model_version == 7
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot)) == 0


def test_known_unapproved_model_can_be_explicitly_requeued(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db, approve=False)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-unapproved")
    with risk_sessions.begin() as db:
        job = db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.occurrence_id == occurrence.occurrence_id
        ))
        assert job.status == "mapping_review"
        assert job.last_error_code == "model_not_approved"
        record_model_event(
            db, model_scope="platform", model_scope_id="platform", model_id=MODEL_ID,
            model_version=1, event_type="approved", actor_id="test-operator",
            approval_reference="approved after initial enqueue",
        )
        requeue_model_review_job(db, job.id)
    _assert_projected(risk_sessions)
    with risk_sessions() as db:
        snapshot = db.scalar(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        ))
        assert snapshot is not None


def test_revocation_blocks_pinned_job_and_explicit_requeue_is_new_versioned_work(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        approved = _register_model(db)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-revoked-after-enqueue")
    with risk_sessions.begin() as db:
        record_model_event(
            db, model_scope="platform", model_scope_id="platform", model_id=MODEL_ID,
            model_version=1, event_type="revoked", actor_id="test-operator",
            approval_reference="later revocation",
        )
        job = db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.occurrence_id == occurrence.occurrence_id
        ))
        assert job.approval_event_id == approved.id
    assert project_pending_batch(session_factory=risk_sessions, batch_size=1) == (1, 0)
    with risk_sessions() as db:
        original = db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.occurrence_id == occurrence.occurrence_id,
            RiskGenerationJob.approval_event_id == approved.id,
        ))
        original_state = (original.model_scope, original.model_scope_id, original.model_id,
                          original.model_version, original.approval_event_id)
        assert original.status == "mapping_review"
        assert original.last_error_code == "model_revoked"
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        )) == 0

    # A new approval does not revive the old pinned job; requeue creates a new job.
    with risk_sessions.begin() as db:
        record_model_event(
            db, model_scope="platform", model_scope_id="platform", model_id=MODEL_ID,
            model_version=1, event_type="approved", actor_id="test-operator",
            approval_reference="explicit reapproval",
        )
        reapproval = _register_model(db, version=2)
        old_job = db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.occurrence_id == occurrence.occurrence_id,
            RiskGenerationJob.approval_event_id == approved.id,
        ))
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        )) == 0
        assert old_job.status == "mapping_review"
        new_job = requeue_model_review_job(
            db, old_job.id, model_identity=("platform", "platform", MODEL_ID, 2)
        )
        assert new_job.id != old_job.id
        assert new_job.approval_event_id == reapproval.id
        assert new_job.model_version == 2
        assert (old_job.model_scope, old_job.model_scope_id, old_job.model_id,
                old_job.model_version, old_job.approval_event_id) == original_state
        assert old_job.status == "mapping_review"
    _assert_projected(risk_sessions)
    assert project_pending_batch(session_factory=risk_sessions, batch_size=1) == (1, 0)
    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (0, 0)
    with risk_sessions() as db:
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        )) == 1
        assert db.scalar(select(RiskScoreSnapshot.model_version).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        )) == 2
        assert db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.occurrence_id == occurrence.occurrence_id,
            RiskGenerationJob.approval_event_id == approved.id,
        )).last_error_code == "model_revoked"


def test_worker_scoring_and_revocation_serialize_on_model_identity_lock(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-revocation-race")
    worker_scored = Barrier(2)
    allow_worker_commit = Barrier(2)
    revoker_started = Event()
    revoker_pid: dict[str, int] = {}

    def worker_transaction():
        with risk_sessions.begin() as db:
            job = db.scalar(select(RiskGenerationJob).where(
                RiskGenerationJob.occurrence_id == occurrence.occurrence_id,
                RiskGenerationJob.status == "pending",
            ).with_for_update())
            result = project_risk_job(db, job)
            db.flush()
            worker_scored.wait(timeout=10)
            allow_worker_commit.wait(timeout=10)
            return result

    def revoke_after_worker_has_written():
        worker_scored.wait(timeout=10)
        with risk_sessions.begin() as db:
            revoker_pid["pid"] = db.scalar(select(func.pg_backend_pid()))
            revoker_started.set()
            return record_model_event(
                db, model_scope="platform", model_scope_id="platform", model_id=MODEL_ID,
                model_version=1, event_type="revoked", actor_id="test-operator",
                approval_reference="race revocation",
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        worker_future = executor.submit(worker_transaction)
        revoker_future = executor.submit(revoke_after_worker_has_written)
        assert revoker_started.wait(timeout=10)
        deadline = time.monotonic() + 5
        observed_advisory_wait = False
        while time.monotonic() < deadline:
            with risk_sessions.begin() as observer:
                wait = observer.execute(
                    text("SELECT wait_event_type, query FROM pg_stat_activity WHERE pid=:pid"),
                    {"pid": revoker_pid["pid"]},
                ).one_or_none()
            if wait and wait.wait_event_type == "Lock" and "pg_advisory_xact_lock" in wait.query:
                observed_advisory_wait = True
                break
            time.sleep(0.01)
        assert observed_advisory_wait, "risk administrator did not wait on worker's model advisory lock"
        allow_worker_commit.wait(timeout=10)
        assert worker_future.result(timeout=10) == "completed"
        assert revoker_future.result(timeout=10).event_type == "revoked"
    with risk_sessions() as db:
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        )) == 1


def test_model_review_requeue_serializes_with_revocation(risk_sessions, monkeypatch):
    """Requeue pins approval under the same identity lock as lifecycle writes."""
    model_id = "risk-requeue-revocation-race"
    _select_model(monkeypatch, model_id=model_id)
    with risk_sessions.begin() as db:
        _register_model(db, model_id=model_id, approve=False)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-requeue-revocation-race")
    with risk_sessions.begin() as db:
        job = db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.occurrence_id == occurrence.occurrence_id
        ))
        assert job.status == "mapping_review"
        approved = record_model_event(
            db, model_scope="platform", model_scope_id="platform", model_id=model_id,
            model_version=1, event_type="approved", actor_id="test-operator",
            approval_reference="approval before concurrent revoke",
        )
        job_id = job.id

    lock_acquired, allow_requeue_commit, revoker_started = Event(), Event(), Event()
    revoker_pid: dict[str, int] = {}

    def requeue_with_held_model_lock():
        with risk_sessions.begin() as db:
            job = db.scalar(select(RiskGenerationJob).where(
                RiskGenerationJob.id == job_id
            ).with_for_update())
            from src.risk.locking import lock_risk_model_identity

            lock_risk_model_identity(db, "platform", "platform", model_id, 1)
            lock_acquired.set()
            if not allow_requeue_commit.wait(timeout=10):
                raise TimeoutError("test did not release the requeue transaction")
            new_job = requeue_model_review_job(db, job.id)
            return new_job.id

    def revoke_model():
        if not lock_acquired.wait(timeout=10):
            raise TimeoutError("requeue did not acquire the model lifecycle lock")
        with risk_sessions.begin() as db:
            revoker_pid["pid"] = db.scalar(select(func.pg_backend_pid()))
            revoker_started.set()
            return record_model_event(
                db, model_scope="platform", model_scope_id="platform", model_id=model_id,
                model_version=1, event_type="revoked", actor_id="test-operator",
                approval_reference="concurrent revocation",
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        requeue_future = executor.submit(requeue_with_held_model_lock)
        revoke_future = executor.submit(revoke_model)
        assert revoker_started.wait(timeout=10)
        deadline = time.monotonic() + 5
        observed_advisory_wait = False
        while time.monotonic() < deadline:
            with risk_sessions() as observer:
                wait = observer.execute(
                    text("SELECT wait_event_type, wait_event FROM pg_stat_activity WHERE pid=:pid"),
                    {"pid": revoker_pid["pid"]},
                ).one_or_none()
            if wait and wait.wait_event_type == "Lock" and wait.wait_event == "advisory":
                observed_advisory_wait = True
                break
            time.sleep(0.01)
        assert observed_advisory_wait, "revocation did not wait for the requeue model lock"
        allow_requeue_commit.set()
        new_job_id = requeue_future.result(timeout=10)
        assert revoke_future.result(timeout=10).event_type == "revoked"

    assert new_job_id != job_id
    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (1, 0)
    with risk_sessions() as db:
        old_job = db.get(RiskGenerationJob, job_id)
        new_job = db.get(RiskGenerationJob, new_job_id)
        assert old_job.status == "mapping_review"
        assert new_job.approval_event_id == approved.id
        assert new_job.status == "mapping_review"
        assert new_job.last_error_code == "model_revoked"
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        )) == 0


def test_unscored_snapshot_is_persisted_idempotently_for_known_model(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
        source = _add_evaluation(
            db, event_id="risk-invalid-source", sequence_no=1, outcome="inconclusive",
            reason_code="evidence_incomplete", evidence=False,
        )
    monkeypatch.setattr(settings, "risk_model_id", None)
    project_findings(session_factory=risk_sessions, batch_size=10)
    with risk_sessions.begin() as db:
        normal = db.scalar(select(FindingOccurrence).where(
            FindingOccurrence.source_key == str(source.id)
        ))
        # The existing DB checks allow individual valid enums but the mismatched
        # type/outcome pair is rejected by the risk scorer, as required.
        invalid_case = FindingCase(
            tenant_id=normal.tenant_id, conversation_id=normal.conversation_id,
            policy_id=normal.policy_id, finding_type="policy_violation", status="open",
            occurrence_count=0, first_seen_at=normal.created_at, last_seen_at=normal.created_at,
        )
        db.add(invalid_case)
        db.flush()
        invalid = FindingOccurrence(
            occurrence_id="f" * 64, tenant_id=normal.tenant_id, case_id=invalid_case.id,
            conversation_id=normal.conversation_id, policy_id=normal.policy_id,
            policy_version=normal.policy_version, finding_contract_version=2,
            finding_type="policy_violation", outcome="inconclusive", reason_code=normal.reason_code,
            severity=normal.severity, source_type="evaluation_run", source_key=str(source.id),
            evaluation_run_id=source.id, evidence_references=[], evidence_integrity_status="not_present",
            integrity_error_code=None, integrity_metadata={}, created_at=normal.created_at,
        )
        db.add(invalid)
        db.flush()
        _select_model(monkeypatch)
        from src.risk.service import enqueue_occurrence_job
        invalid_job = enqueue_occurrence_job(db, invalid)
        assert invalid_job is not None
        invalid_job_id = invalid_job.id

    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (1, 0)
    with risk_sessions() as db:
        job = db.get(RiskGenerationJob, invalid_job_id)
        snapshot = db.scalar(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == "f" * 64
        ))
        assert job.status == "unscored"
        assert job.last_error_code is None
        assert snapshot is not None
        assert snapshot.scoring_status == "unscored"
        assert snapshot.score is None and snapshot.score_band is None
        assert snapshot.model_version == 1 and snapshot.tenant_id == invalid.tenant_id
        assert "finding_outcome_mismatch" in snapshot.reason_codes
    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (1, 0)
    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (0, 0)
    with risk_sessions() as db:
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == "f" * 64
        )) == 1


def test_case_fingerprint_change_creates_new_idempotent_generation(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        approval = _register_model(db)
    first = _create_occurrence(risk_sessions, event_id="risk-case-fingerprint-1", sequence_no=1)
    assert project_pending_batch(session_factory=risk_sessions, batch_size=1) == (1, 0)
    with risk_sessions() as db:
        case_snapshot_job = db.scalar(select(RiskGenerationJob).where(
            RiskGenerationJob.case_id == first.case_id, RiskGenerationJob.status == "pending"
        ))
    assert case_snapshot_job is not None
    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (1, 0)

    second = _create_occurrence(
        risk_sessions, event_id="risk-case-fingerprint-2", sequence_no=2, evidence=False
    )
    assert second.case_id == first.case_id
    # Persist an intermediate case job while the new occurrence has no score yet.
    with risk_sessions.begin() as db:
        case = db.get(FindingCase, first.case_id)
        old_case_job = _enqueue_case_job(
            db, case, ("platform", "platform", MODEL_ID, 1), approval.id
        )
        old_id, old_fingerprint = old_case_job.id, old_case_job.input_fingerprint
    assert project_pending_batch(session_factory=risk_sessions, batch_size=1) == (1, 0)
    with risk_sessions() as db:
        old_case_job = db.get(RiskGenerationJob, old_id)
        assert old_case_job.status == "pending"
    with risk_sessions.begin() as db:
        case = db.get(FindingCase, first.case_id)
        current_job = _enqueue_case_job(
            db, case, ("platform", "platform", MODEL_ID, 1), approval.id
        )
        assert current_job.input_fingerprint != old_fingerprint
        assert current_job.id != old_id
        duplicate = _enqueue_case_job(
            db, case, ("platform", "platform", MODEL_ID, 1), approval.id
        )
        assert duplicate.input_fingerprint == current_job.input_fingerprint
        assert duplicate.id == current_job.id
    # Run old (stale) and current jobs; the stale job is terminal and creates no snapshot.
    assert project_pending_batch(session_factory=risk_sessions, batch_size=1) == (1, 0)
    assert project_pending_batch(session_factory=risk_sessions, batch_size=1) == (1, 0)
    with risk_sessions() as db:
        assert db.get(RiskGenerationJob, old_id).last_error_code == "superseded_input_fingerprint"
        snapshots = db.scalars(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.case_id == first.case_id
        ).order_by(RiskScoreSnapshot.id)).all()
        assert len(snapshots) == 2
        assert snapshots[0].input_fingerprint != snapshots[1].input_fingerprint


def test_multi_occurrence_case_aggregation_uses_exact_occurrence_snapshots(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
    first = _create_occurrence(risk_sessions, event_id="risk-multi-occurrence-1", sequence_no=1)
    second = _create_occurrence(
        risk_sessions, event_id="risk-multi-occurrence-2", sequence_no=2, evidence=False
    )
    assert first.case_id == second.case_id
    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (2, 0)
    assert project_pending_batch(session_factory=risk_sessions, batch_size=10) == (2, 0)
    with risk_sessions() as db:
        occurrence_snapshots = db.scalars(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id.in_([first.occurrence_id, second.occurrence_id])
        )).all()
        case_snapshots = db.scalars(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.case_id == first.case_id
        )).all()
        assert len(occurrence_snapshots) == 2
        assert len(case_snapshots) == 1
        breakdown = case_snapshots[0].tier_breakdown["confirmed_violation"]
        assert breakdown["scored_count"] == 2
        assert breakdown["max_score"] == 90
        assert case_snapshots[0].integrity_breakdown["verified"] == 1
        assert case_snapshots[0].integrity_breakdown["quarantined"] == 1
        assert case_snapshots[0].requires_integrity_review is True


def test_model_and_snapshot_rows_are_append_only(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-append-only")
    _assert_projected(risk_sessions)
    with risk_sessions.begin() as db:
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                approval = db.scalar(select(RiskModelApprovalEvent))
                approval.actor_id = "tampered"
                db.flush()
    with risk_sessions.begin() as db:
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                model = db.get(RiskModelVersion, ("platform", "platform", MODEL_ID, 1))
                model.definition = {"severity_mapping": {}}
                db.flush()
    with risk_sessions.begin() as db:
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                snapshot = db.scalar(select(RiskScoreSnapshot).where(
                    RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
                ))
                snapshot.score = 1
                db.flush()


def test_cross_tenant_occurrence_reference_is_rejected(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-cross-tenant-target")
    with risk_sessions.begin() as db:
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(RiskScoreSnapshot(
                    tenant_id="another-tenant", occurrence_id=occurrence.occurrence_id, case_id=None,
                    model_scope="platform", model_scope_id="platform", model_id=MODEL_ID, model_version=1,
                    approval_event_id=db.scalar(select(RiskModelApprovalEvent.id)),
                    finding_tier="confirmed_violation", scoring_status="scored", score=90, score_band=None,
                    review_required=False, requires_integrity_review=False,
                    evidence_integrity_status="verified", review_classifications=[], reason_codes=[],
                    dimension_breakdown={}, input_snapshot={}, input_fingerprint="b" * 64,
                ))
                db.flush()


def test_tenant_scoped_model_cannot_be_used_by_another_tenant(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-tenant-model-target")
    with risk_sessions.begin() as db:
        register_model_version(
            db, model_scope="tenant", model_scope_id="different-tenant", model_id=MODEL_ID,
            model_version=1, scoring_contract_version=1, definition=MODEL_DEF,
        )
        record_model_event(
            db, model_scope="tenant", model_scope_id="different-tenant", model_id=MODEL_ID,
            model_version=1, event_type="approved", actor_id="test-operator",
            approval_reference="tenant scope constraint test",
        )
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(RiskScoreSnapshot(
                    tenant_id=occurrence.tenant_id, occurrence_id=occurrence.occurrence_id, case_id=None,
                    model_scope="tenant", model_scope_id="different-tenant", model_id=MODEL_ID, model_version=1,
                    approval_event_id=db.scalar(select(RiskModelApprovalEvent.id).where(
                        RiskModelApprovalEvent.model_scope == "tenant"
                    )), finding_tier="confirmed_violation", scoring_status="scored", score=90,
                    score_band=None, review_required=False, requires_integrity_review=False,
                    evidence_integrity_status="verified", review_classifications=[], reason_codes=[],
                    dimension_breakdown={}, input_snapshot={}, input_fingerprint="c" * 64,
                ))
                db.flush()


def test_snapshot_requires_exactly_one_tenant_scoped_target(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-target-check")
    with risk_sessions.begin() as db:
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(RiskScoreSnapshot(
                    tenant_id=occurrence.tenant_id, occurrence_id=occurrence.occurrence_id,
                    case_id=occurrence.case_id, model_scope="platform", model_scope_id="platform",
                    model_id=MODEL_ID, model_version=1,
                    approval_event_id=db.scalar(select(RiskModelApprovalEvent.id)),
                    finding_tier="confirmed_violation",
                    scoring_status="scored", score=90, score_band=None,
                    review_required=False, requires_integrity_review=False,
                    evidence_integrity_status="verified", review_classifications=[], reason_codes=[],
                    dimension_breakdown={}, input_snapshot={}, input_fingerprint="a" * 64,
                ))
                db.flush()


def test_concurrent_workers_do_not_duplicate_occurrence_snapshot(risk_sessions, monkeypatch):
    _select_model(monkeypatch)
    with risk_sessions.begin() as db:
        _register_model(db)
    occurrence = _create_occurrence(risk_sessions, event_id="risk-concurrent-worker")
    barrier = Barrier(2)

    def worker():
        barrier.wait(timeout=5)
        return project_pending_batch(session_factory=risk_sessions, batch_size=1)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: worker(), range(2)))
    assert sum(done for done, _ in results) == 1, results
    with risk_sessions() as db:
        assert db.scalar(select(func.count()).select_from(RiskScoreSnapshot).where(
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id
        )) == 1
