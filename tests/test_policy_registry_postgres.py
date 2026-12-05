"""Policy registry integration checks against an explicitly disposable PostgreSQL DB."""

from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import os
from threading import Barrier
import uuid

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.db.base import Base
from src.policies.registry import (
    PolicyNotFoundError,
    PolicyOwnerMismatchError,
    PolicyStateError,
    activate_policy_version,
    create_policy_draft,
    get_effective_policy,
    get_policy_version,
    list_policy_versions,
    retire_policy_version,
)
from src.policies.service import evaluate_active_policy, evaluate_historical_policy
from src.policies.templates import policy_templates
from src.schemas.policies import PolicyDraft, PolicyStatus
from src.schemas.policies import EvaluationRequest

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
ALLOW_NONDISPOSABLE_TEST_DATABASE = os.getenv("ALLOW_NONDISPOSABLE_TEST_DATABASE") == "1"
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="requires TEST_DATABASE_URL targeting the disposable sentinelx_test database",
)


@pytest.fixture
def policy_db():
    url = validate_test_database_url(
        TEST_DATABASE_URL,
        settings.database_url,
        allow_nondisposable=ALLOW_NONDISPOSABLE_TEST_DATABASE,
        required_database="sentinelx_test",
    )
    admin_engine = create_engine(url, connect_args={"connect_timeout": 5})
    schema = f"sentinelx_policy_{uuid.uuid4().hex}"
    engine = None
    created = False
    try:
        from sqlalchemy import text

        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        engine = create_engine(
            url,
            pool_size=4,
            max_overflow=0,
            pool_timeout=5,
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=15000 -c lock_timeout=5000"},
        )
        install_test_search_path(engine, schema)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, autoflush=False, autocommit=False)
        yield sessions
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            from sqlalchemy import text

            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def draft_for(template=None, policy_id=None):
    template = template or policy_templates()[0]
    return PolicyDraft(
        policy_id=policy_id or template.policy_id,
        name=template.name,
        description=template.description,
        category=template.category,
        severity=template.severity,
        rule_key=template.rule_key,
        required_facts=template.required_facts,
        conditions=template.conditions,
    )


def approve(db, tenant_id, policy_id, version):
    return activate_policy_version(
        db,
        tenant_id=tenant_id,
        policy_id=policy_id,
        version=version,
        approved_by="reviewer-1",
        approval_reference="ticket-approval-009",
        approved_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )


def test_policy_activation_requires_explicit_approval_and_versions_are_immutable(policy_db):
    sessions = policy_db
    with sessions.begin() as db:
        first = create_policy_draft(db, tenant_id="tenant-a", owner_id="owner-a", draft=draft_for())
        assert first.version == 1
        assert first.status == PolicyStatus.DRAFT
        assert get_effective_policy(db, tenant_id="tenant-a", policy_id=first.policy_id) is None
        with pytest.raises(ValueError, match="approved_by and approval_reference"):
            activate_policy_version(
                db,
                tenant_id="tenant-a",
                policy_id=first.policy_id,
                version=1,
                approved_by=" ",
                approval_reference="",
                approved_at=datetime.now(timezone.utc),
            )

    with sessions.begin() as db:
        active = approve(db, "tenant-a", first.policy_id, 1)
        assert active.status == PolicyStatus.ACTIVE

    with sessions.begin() as db:
        with pytest.raises(PolicyStateError, match="create a new version"):
            approve(db, "tenant-a", first.policy_id, 1)
        second = create_policy_draft(db, tenant_id="tenant-a", owner_id="owner-a", draft=draft_for())
        assert second.version == 2
        second_active = approve(db, "tenant-a", first.policy_id, 2)
        assert second_active.status == PolicyStatus.ACTIVE

    with sessions() as db:
        versions = list_policy_versions(db, tenant_id="tenant-a", policy_id=first.policy_id)
        assert [version.version for version in versions] == [1, 2]
        assert versions[0].status == PolicyStatus.RETIRED
        assert versions[1].status == PolicyStatus.ACTIVE
        historical = get_policy_version(db, tenant_id="tenant-a", policy_id=first.policy_id, version=1)
        assert historical is not None and historical.status == PolicyStatus.RETIRED


def test_policy_registry_is_tenant_scoped(policy_db):
    sessions = policy_db
    policy_id = "tenant-isolation-example"
    with sessions.begin() as db:
        create_policy_draft(db, tenant_id="tenant-a", owner_id="owner-a", draft=draft_for(policy_id=policy_id))
        create_policy_draft(db, tenant_id="tenant-b", owner_id="owner-b", draft=draft_for(policy_id=policy_id))
        approve(db, "tenant-a", policy_id, 1)

    with sessions() as db:
        assert get_effective_policy(db, tenant_id="tenant-a", policy_id=policy_id) is not None
        assert get_effective_policy(db, tenant_id="tenant-b", policy_id=policy_id) is None
        assert get_policy_version(db, tenant_id="tenant-b", policy_id=policy_id, version=1).owner_id == "owner-b"
        evaluation = EvaluationRequest(
            tenant_id="tenant-b",
            conversation_id="conversation-b",
            events=(),
            facts=(),
            evidence_complete=True,
            evaluated_at=datetime.now(timezone.utc),
        )
        with pytest.raises(ValueError, match="evaluation tenant"):
            evaluate_active_policy(
                db,
                tenant_id="tenant-a",
                policy_id=policy_id,
                request=evaluation,
            )
        with pytest.raises(PolicyNotFoundError):
            evaluate_active_policy(
                db,
                tenant_id="tenant-b",
                policy_id=policy_id,
                request=evaluation,
            )
        with pytest.raises(PolicyNotFoundError):
            approve(db, "tenant-b", policy_id, 99)
        with pytest.raises(PolicyOwnerMismatchError):
            create_policy_draft(db, tenant_id="tenant-a", owner_id="different-owner", draft=draft_for(policy_id=policy_id))


def test_concurrent_draft_creation_assigns_sequential_versions(policy_db):
    sessions = policy_db
    barrier = Barrier(2)

    def create_one():
        with sessions.begin() as db:
            barrier.wait(timeout=5)
            result = create_policy_draft(
                db, tenant_id=" tenant-concurrent ", owner_id="owner", draft=draft_for(policy_id=" concurrent-policy ")
            )
            return result.version

    with ThreadPoolExecutor(max_workers=2) as executor:
        versions = sorted(future.result(timeout=10) for future in [executor.submit(create_one) for _ in range(2)])

    assert versions == [1, 2]
    with sessions() as db:
        rows = list_policy_versions(db, tenant_id="tenant-concurrent", policy_id="concurrent-policy")
        assert [row.version for row in rows] == [1, 2]


def test_concurrent_activations_leave_one_consistent_active_version(policy_db):
    sessions = policy_db
    with sessions.begin() as db:
        first = create_policy_draft(db, tenant_id="tenant-activation", owner_id="owner", draft=draft_for(policy_id="activation"))
        second = create_policy_draft(db, tenant_id="tenant-activation", owner_id="owner", draft=draft_for(policy_id="activation"))
    barrier = Barrier(2)

    def activate(version):
        with sessions.begin() as db:
            barrier.wait(timeout=5)
            return approve(db, "tenant-activation", "activation", version).version

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(activate, version) for version in (first.version, second.version)]
        # Locking the identity row serializes these operations. Unexpected database
        # errors are surfaced by Future.result instead of being treated as success.
        activated = [future.result(timeout=10) for future in futures]
    with sessions() as db:
        rows = list_policy_versions(db, tenant_id="tenant-activation", policy_id="activation")
        active = [row for row in rows if row.status == PolicyStatus.ACTIVE]
        assert len(active) == 1
        assert active[0].version in activated
        assert get_effective_policy(db, tenant_id="tenant-activation", policy_id="activation") == active[0]


def test_retire_and_historical_evaluation(policy_db):
    sessions = policy_db
    with sessions.begin() as db:
        draft = create_policy_draft(db, tenant_id="tenant-retire", owner_id="owner", draft=draft_for(policy_id="historical"))
        approve(db, "tenant-retire", "historical", draft.version)
    request = EvaluationRequest(
        tenant_id="tenant-retire", conversation_id="conversation", events=(), facts=(),
        evidence_complete=True, evaluated_at=datetime.now(timezone.utc),
    )
    with sessions.begin() as db:
        retired = retire_policy_version(db, tenant_id=" tenant-retire ", policy_id=" historical ", version=1)
        assert retired.status == PolicyStatus.RETIRED
    with sessions() as db:
        historical = evaluate_historical_policy(
            db, tenant_id=" tenant-retire ", policy_id=" historical ", version=1, request=request
        )
        assert historical.policy_version == 1
        assert historical.outcome.value == "not_applicable"
        assert get_effective_policy(db, tenant_id="tenant-retire", policy_id="historical") is None


@pytest.mark.parametrize("tenant_id,policy_id", [("  ", "id"), ("tenant", " \t ")])
def test_registry_rejects_blank_normalized_identifiers(policy_db, tenant_id, policy_id):
    with policy_db.begin() as db:
        with pytest.raises(ValueError, match="required"):
            create_policy_draft(db, tenant_id=tenant_id, owner_id="owner", draft=draft_for(policy_id=policy_id))
