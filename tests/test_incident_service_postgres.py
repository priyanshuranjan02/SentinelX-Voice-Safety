"""Incident transaction, tenant and concurrency checks on isolated PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
from threading import Barrier

import pytest
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from postgres_test_support import install_test_search_path, validate_test_database_url
from test_finding_persistence_postgres import isolated_database, _ensure_conversation, _ensure_policy
from src.core.config import settings
from src.db.models import (
    FindingCase, Incident, IncidentCaseLink, IncidentEvent,
)
from src.api.routes.incidents import incident_metrics
from src.incidents.service import (
    IncidentConflict, IncidentPolicyUnavailable, assign_incident, create_incident,
    transition_incident, update_case_link,
)
from src.operators.access import (
    OperatorAccessDenied,
    OperatorContext,
    RUNTIME_PROTECTED_TABLES,
    resolve_operator_context,
)
from src.operators.identity import OperatorPrincipal
from src.operators.provisioning import provision_operator_membership

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL"),
    reason="requires TEST_DATABASE_URL targeting disposable sentinelx_test",
)
TEST_RUNTIME_DATABASE_URL = os.getenv("TEST_RUNTIME_DATABASE_URL")

TENANT = "finding-tenant"


def _prepare(sessions, case_ids=(1, 2)):
    with sessions.begin() as db:
        _ensure_conversation(db)
        _ensure_policy(db)
        for case_id in case_ids:
            finding_type = "policy_violation" if case_id % 2 else "unresolved_evidence"
            db.add(FindingCase(
                id=case_id, tenant_id=TENANT, conversation_id="finding-conversation",
                policy_id="finding-policy", finding_type=finding_type, status="open",
                occurrence_count=0, first_seen_at=datetime.now(timezone.utc),
                last_seen_at=datetime.now(timezone.utc), version=0,
            ))
        operator_id, _created, _roles = provision_operator_membership(
            db, tenant_id=TENANT, issuer="https://id.test", subject="incident-operator",
            roles={"manager", "responder"}, actor_label="test", change_reference="case-setup",
        )
    context = OperatorContext(
        principal=OperatorPrincipal(issuer="https://id.test", subject="incident-operator"),
        operator_id=operator_id, tenant_id=TENANT, roles=frozenset({"manager", "responder"}),
    )
    return context


def _tenant(db):
    db.execute(text("SELECT set_config('app.tenant_id', :tenant, true)"), {"tenant": TENANT})


def test_incident_creation_commands_links_and_gated_actions_are_transactional():
    with isolated_database() as (sessions, engine, _schema, _admin_engine):
        context = _prepare(sessions)
        with sessions.begin() as db:
            _tenant(db)
            incident, created = create_incident(
                db, context=context, case_id=1, idempotency_key="create-1",
            )
            incident_id = incident.id
            assert created is True and incident.version == 1 and incident.status == "open"
        with sessions.begin() as db:
            _tenant(db)
            duplicate, created = create_incident(
                db, context=context, case_id=1, idempotency_key="create-1",
            )
            assert duplicate.id == incident_id and created is False
            with pytest.raises(IncidentConflict, match="different content"):
                create_incident(db, context=context, case_id=2, idempotency_key="create-1")

        with sessions.begin() as db:
            _tenant(db)
            incident, created = transition_incident(
                db, context=context, incident_id=incident_id, expected_version=1,
                action="acknowledge", command_key="ack-1",
            )
            assert created is True and incident.version == 2 and incident.status == "acknowledged"
            first_ack = incident.first_acknowledged_at
        with sessions.begin() as db:
            _tenant(db)
            retry, created = transition_incident(
                db, context=context, incident_id=incident_id, expected_version=1,
                action="acknowledge", command_key="ack-1",
            )
            assert retry.version == 2 and created is False
        with sessions.begin() as db:
            _tenant(db)
            with pytest.raises(IncidentConflict, match="stale"):
                transition_incident(
                    db, context=context, incident_id=incident_id, expected_version=1,
                    action="investigate", command_key="investigate-stale",
                )
        with sessions.begin() as db:
            _tenant(db)
            incident, _ = transition_incident(
                db, context=context, incident_id=incident_id, expected_version=2,
                action="investigate", command_key="investigate-1",
            )
            assert incident.version == 3 and incident.status == "investigating"
            assert incident.first_acknowledged_at == first_ack
            assert incident.first_investigated_at is not None
        with sessions.begin() as db:
            _tenant(db)
            incident = update_case_link(
                db, context=context, incident_id=incident_id, case_id=2,
                expected_version=3, command_key="link-2",
            )
            assert incident.version == 4
        with sessions.begin() as db:
            _tenant(db)
            incident = update_case_link(
                db, context=context, incident_id=incident_id, case_id=1,
                expected_version=4, command_key="unlink-1", unlink=True,
            )
            assert incident.version == 5
            with pytest.raises(IncidentConflict, match="at least one"):
                update_case_link(
                    db, context=context, incident_id=incident_id, case_id=2,
                    expected_version=5, command_key="unlink-final", unlink=True,
                )
            with pytest.raises(IncidentPolicyUnavailable):
                transition_incident(
                    db, context=context, incident_id=incident_id, expected_version=5,
                    action="resolve", command_key="resolve-gated",
                )
            assert db.scalar(select(func.count()).select_from(IncidentEvent).where(
                IncidentEvent.tenant_id == TENANT, IncidentEvent.incident_id == incident_id,
            )) == 5
        with sessions() as db:
            _tenant(db)
            assert db.scalar(select(func.count()).select_from(IncidentCaseLink).where(
                IncidentCaseLink.tenant_id == TENANT,
                IncidentCaseLink.incident_id == incident_id,
                IncidentCaseLink.unlinked_at.is_(None),
            )) == 1
            assert db.scalar(select(Incident.priority).where(Incident.id == incident_id)) is None


def test_concurrent_identical_incident_creation_is_idempotent():
    with isolated_database() as (sessions, _engine, _schema, _admin_engine):
        context = _prepare(sessions, case_ids=(1,))
        barrier = Barrier(2)

        def create():
            with sessions.begin() as db:
                _tenant(db)
                barrier.wait(timeout=5)
                incident, created = create_incident(
                    db, context=context, case_id=1, idempotency_key="same-create-key",
                )
                return incident.id, created

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _i: create(), range(2)))
        assert len({incident_id for incident_id, _created in results}) == 1
        assert sorted(created for _incident_id, created in results) == [False, True]
        with sessions() as db:
            _tenant(db)
            assert db.scalar(select(func.count()).select_from(Incident)) == 1
            assert db.scalar(select(func.count()).select_from(IncidentEvent)) == 1


def test_concurrent_incident_commands_have_one_version_winner():
    with isolated_database() as (sessions, _engine, _schema, _admin_engine):
        context = _prepare(sessions, case_ids=(1,))
        with sessions.begin() as db:
            _tenant(db)
            incident, _ = create_incident(db, context=context, case_id=1, idempotency_key="create-concurrent")
            incident_id = incident.id
        barrier = Barrier(2)

        def acknowledge(index):
            try:
                with sessions.begin() as db:
                    _tenant(db)
                    barrier.wait(timeout=5)
                    incident, _ = transition_incident(
                        db, context=context, incident_id=incident_id, expected_version=1,
                        action="acknowledge", command_key=f"ack-{index}",
                    )
                    return ("ok", incident.version)
            except IncidentConflict:
                return ("conflict", None)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(acknowledge, (1, 2)))
        assert [result[0] for result in results].count("ok") == 1
        assert [result[0] for result in results].count("conflict") == 1
        with sessions() as db:
            _tenant(db)
            incident = db.scalar(select(Incident).where(Incident.id == incident_id))
            assert incident.version == 2 and incident.status == "acknowledged"
            assert db.scalar(select(func.count()).select_from(IncidentEvent).where(
                IncidentEvent.incident_id == incident_id,
                IncidentEvent.event_type == "acknowledged",
            )) == 1


def test_alembic_installed_triggers_protect_history_and_audit_atomicity():
    with isolated_database() as (sessions, _engine, _schema, _admin_engine):
        context = _prepare(sessions, case_ids=(1,))
        with sessions.begin() as db:
            _tenant(db)
            incident, _ = create_incident(db, context=context, case_id=1, idempotency_key="trigger-create")
            incident_id = incident.id

        with pytest.raises(DBAPIError, match="append-only"):
            with sessions.begin() as db:
                _tenant(db)
                db.execute(text(
                    "UPDATE incident_events SET event_type='investigating' "
                    "WHERE tenant_id=:tenant AND incident_id=:incident"
                ), {"tenant": TENANT, "incident": incident_id})

        # A projection update without its matching immutable event must fail at commit.
        with pytest.raises(DBAPIError, match="matching audit event"):
            with sessions.begin() as db:
                _tenant(db)
                db.execute(text(
                    "UPDATE incidents SET status='acknowledged', version=version+1 "
                    "WHERE tenant_id=:tenant AND id=:incident"
                ), {"tenant": TENANT, "incident": incident_id})

        with sessions.begin() as db:
            _tenant(db)
            current = db.scalar(select(Incident).where(Incident.tenant_id == TENANT, Incident.id == incident_id))
            assert current.status == "open" and current.version == 1


def test_assignment_requires_an_active_incident_role_and_versions_the_command():
    with isolated_database() as (sessions, _engine, _schema, _admin_engine):
        context = _prepare(sessions, case_ids=(1,))
        with sessions.begin() as db:
            target_id, _created, _roles = provision_operator_membership(
                db, tenant_id=TENANT, issuer="https://id.test", subject="incident-responder",
                roles={"responder"}, actor_label="test", change_reference="responder-grant",
            )
        with sessions.begin() as db:
            _tenant(db)
            incident, _ = create_incident(db, context=context, case_id=1, idempotency_key="assign-create")
            incident_id = incident.id
        with sessions.begin() as db:
            _tenant(db)
            assigned = assign_incident(
                db, context=context, incident_id=incident_id, expected_version=1,
                command_key="assign-1", assignee_operator_id=target_id,
            )
            assert assigned.assignee_operator_id == target_id
            assert assigned.version == 2
            assert db.scalar(select(func.count()).select_from(IncidentEvent).where(
                IncidentEvent.incident_id == incident_id,
                IncidentEvent.event_type == "assigned",
            )) == 1


def test_incident_metrics_are_tenant_scoped_and_use_explicit_utc_window():
    created_at = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)

    def set_fixture_incident_timestamp(session, _flush_context, _instances):
        for row in session.new:
            if isinstance(row, Incident) and row.created_at is None:
                row.created_at = created_at

    # Incident.created_at is database-protected as immutable, so seed the fixed
    # test timestamp on INSERT instead of updating it after create_incident().
    with isolated_database() as (sessions, _engine, _schema, _admin_engine):
        # Attach the hook to this fixture's factory, never to the global Session
        # class, so unrelated tests and application sessions cannot be affected.
        event.listen(sessions, "before_flush", set_fixture_incident_timestamp)
        try:
            context = _prepare(sessions, case_ids=(1,))
            with sessions.begin() as db:
                _tenant(db)
                create_incident(db, context=context, case_id=1, idempotency_key="metrics-create")
            with sessions.begin() as db:
                _tenant(db)
                result = incident_metrics(
                    window_start=datetime(2026, 12, 4, tzinfo=timezone.utc),
                    window_end=datetime(2026, 12, 6, tzinfo=timezone.utc),
                    context=context,
                    db=db,
                )
                assert result["window_basis"] == "incident_created_at_utc"
                assert result["incident_count_by_status"] == {"open": 1}
                assert result["incident_count_by_priority"] == {"unassigned": 1}
                assert result["incident_count_by_finding_type"] == {"policy_violation": 1}
                assert result["unassigned_nonclosed_count"] == 1
                assert result["case_review_backlog_by_model"] == []
        finally:
            event.remove(sessions, "before_flush", set_fixture_incident_timestamp)


def test_nonowner_runtime_role_enforces_incident_tenant_rls():
    if not TEST_RUNTIME_DATABASE_URL:
        pytest.skip("requires TEST_RUNTIME_DATABASE_URL using standalone sentinelx_runtime on sentinelx_test")
    with isolated_database() as (sessions, engine, schema, _admin_engine):
        context = _prepare(sessions, case_ids=(1,))
        with sessions.begin() as db:
            _tenant(db)
            incident, _ = create_incident(db, context=context, case_id=1, idempotency_key="rls-incident")
            incident_id = incident.id
        runtime_url = validate_test_database_url(
            TEST_RUNTIME_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
        )
        if make_url(runtime_url).username != "sentinelx_runtime":
            pytest.fail("TEST_RUNTIME_DATABASE_URL must use standalone sentinelx_runtime")
        runtime_engine = create_engine(
            runtime_url,
            pool_pre_ping=True,
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
        )
        install_test_search_path(runtime_engine, schema)
        runtime_sessions = sessionmaker(bind=runtime_engine, expire_on_commit=False)
        with engine.begin() as connection:
            connection.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO sentinelx_runtime'))
            connection.execute(text(
                'GRANT SELECT ON operator_identities, tenant_operator_memberships, '
                'tenant_operator_role_grants, incidents, incident_case_links, incident_events '
                'TO sentinelx_runtime'
            ))
        try:
            with runtime_sessions.begin() as db:
                verified_context = resolve_operator_context(
                    db, principal=context.principal, tenant_id=TENANT,
                    required_roles=frozenset({"viewer", "responder", "manager"}),
                    protected_tables=RUNTIME_PROTECTED_TABLES,
                    protected_schema=schema,
                )
                assert verified_context.operator_id == context.operator_id
                assert db.scalar(text("SELECT current_user")) == "sentinelx_runtime"
                assert db.scalar(select(func.count()).select_from(Incident).where(Incident.id == incident_id)) == 1
                db.execute(text("SELECT set_config('app.tenant_id', 'other-tenant', true)"))
                assert db.scalar(select(func.count()).select_from(Incident)) == 0

            with runtime_sessions.begin() as db:
                with pytest.raises(OperatorAccessDenied):
                    resolve_operator_context(
                        db, principal=context.principal, tenant_id="other-tenant",
                        required_roles=frozenset({"viewer", "responder", "manager"}),
                        protected_tables=RUNTIME_PROTECTED_TABLES,
                        protected_schema=schema,
                    )
                assert db.scalar(select(func.count()).select_from(Incident)) == 0
        finally:
            runtime_engine.dispose()
