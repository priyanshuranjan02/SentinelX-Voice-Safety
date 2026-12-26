"""Live API/worker role isolation on an Alembic-migrated disposable schema."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
import threading
from types import SimpleNamespace
import uuid

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request
from starlette.responses import Response

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.db.models import OperatorIdentity, OperatorSession
from src.operators.access import require_safe_runtime_role
from src.operators import workos_auth
from src.schemas.events import VoiceEventIn
from src.api.routes.events import _persist_event

ADMIN_URL = os.getenv("TEST_DATABASE_URL")
API_URL = os.getenv("TEST_API_DATABASE_URL")
RUNTIME_URL = os.getenv("TEST_RUNTIME_DATABASE_URL")
MIGRATION_URL = os.getenv("MIGRATION_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not all((ADMIN_URL, API_URL, RUNTIME_URL, MIGRATION_URL)),
    reason=(
        "requires TEST_DATABASE_URL, TEST_API_DATABASE_URL, and "
        "TEST_RUNTIME_DATABASE_URL plus MIGRATION_DATABASE_URL using "
        "sentinelx_migrator, targeting disposable sentinelx_test"
    ),
)


def _role_engine(value: str, role: str):
    url = validate_test_database_url(value, settings.database_url, required_database="sentinelx_test")
    if make_url(url).username != role:
        raise ValueError(f"test URL must use {role}")
    return create_engine(
        url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
    )


@pytest.fixture
def role_schema():
    admin_url = validate_test_database_url(
        ADMIN_URL, settings.database_url, required_database="sentinelx_test"
    )
    admin_engine = create_engine(admin_url, connect_args={"connect_timeout": 5})
    api_engine = runtime_engine = migration_engine = None
    schema = f"sentinelx_api_roles_{uuid.uuid4().hex}"
    created = False
    try:
        api_engine = _role_engine(API_URL, "sentinelx_api")
        runtime_engine = _role_engine(RUNTIME_URL, "sentinelx_runtime")
        migration_url = validate_test_database_url(
            MIGRATION_URL, settings.database_url, required_database="sentinelx_test"
        )
        if make_url(migration_url).username != "sentinelx_migrator":
            raise ValueError("MIGRATION_DATABASE_URL must use sentinelx_migrator")
        migration_engine = create_engine(
            migration_url,
            pool_pre_ping=True,
            connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
        )
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
            connection.execute(text(f'GRANT USAGE, CREATE ON SCHEMA "{schema}" TO sentinelx_migrator'))
        created = True
        install_test_search_path(admin_engine, schema)
        install_test_search_path(migration_engine, schema)
        with admin_engine.connect() as connection:
            assert connection.scalar(text("SELECT current_schema()")) == schema
        with migration_engine.connect() as connection:
            assert connection.scalar(text("SELECT current_user")) == "sentinelx_migrator"
            assert connection.scalar(text("SELECT current_schema()")) == schema
            connection.commit()
            cfg = Config("alembic.ini")
            cfg.attributes["connection"] = connection
            command.upgrade(cfg, "head")
            connection.commit()

        with admin_engine.begin() as connection:
            connection.execute(text(f"REVOKE CREATE ON SCHEMA \"{schema}\" FROM sentinelx_migrator"))

        quoted = f'"{schema}"'
        with admin_engine.begin() as connection:
            connection.execute(text(f"GRANT USAGE ON SCHEMA {quoted} TO sentinelx_api, sentinelx_runtime"))
            connection.execute(text(f"ALTER TABLE {quoted}.operator_sessions OWNER TO sentinelx_migrator"))
            connection.execute(text(
                f"GRANT SELECT, INSERT ON TABLE {quoted}.operator_sessions TO sentinelx_api"
            ))
            connection.execute(text(
                f"GRANT UPDATE (access_token_encrypted, refresh_token_encrypted, last_seen_at, revoked_at) "
                f"ON TABLE {quoted}.operator_sessions TO sentinelx_api"
            ))
            connection.execute(text(f"REVOKE ALL PRIVILEGES ON TABLE {quoted}.operator_sessions FROM PUBLIC, sentinelx_runtime"))
            # Representative API event-ingestion grants, scoped only to this test schema.
            connection.execute(text(f"GRANT SELECT, INSERT ON TABLE {quoted}.voice_events TO sentinelx_api"))
            connection.execute(text(f"GRANT SELECT, INSERT ON TABLE {quoted}.conversations TO sentinelx_api"))
            connection.execute(text(f"GRANT SELECT ON TABLE {quoted}.incidents, {quoted}.incident_case_links TO sentinelx_api"))
            connection.execute(text(
                f"GRANT UPDATE (status, first_sequence_no, last_sequence_no, updated_at) "
                f"ON TABLE {quoted}.conversations TO sentinelx_api"
            ))
            connection.execute(text(
                f"GRANT UPDATE (status, assignee_operator_id, version, first_acknowledged_at, "
                f"first_investigated_at, updated_at) ON TABLE {quoted}.incidents TO sentinelx_api"
            ))
            connection.execute(text(
                f"GRANT UPDATE (unlinked_at) ON TABLE {quoted}.incident_case_links TO sentinelx_api"
            ))
            connection.execute(text(f"GRANT INSERT ON TABLE {quoted}.outbox_records TO sentinelx_api"))
            connection.execute(text(
                f"GRANT SELECT (id, created_at) ON TABLE {quoted}.outbox_records TO sentinelx_api"
            ))
            connection.execute(text(
                f"GRANT USAGE ON SEQUENCE {quoted}.voice_events_id_seq, {quoted}.outbox_records_id_seq "
                "TO sentinelx_api"
            ))

        install_test_search_path(api_engine, schema)
        install_test_search_path(runtime_engine, schema)
        yield (
            sessionmaker(bind=admin_engine, expire_on_commit=False),
            sessionmaker(bind=api_engine, expire_on_commit=False),
            sessionmaker(bind=runtime_engine, expire_on_commit=False),
            schema,
        )
    finally:
        if migration_engine is not None:
            migration_engine.dispose()
        if api_engine is not None:
            api_engine.dispose()
        if runtime_engine is not None:
            runtime_engine.dispose()
        if created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def test_api_session_lifecycle_and_worker_denial_with_column_grants(role_schema):
    admin_sessions, api_sessions, runtime_sessions, schema = role_schema
    session_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    row = OperatorSession(
        session_id=session_id,
        cookie_hash=uuid.uuid4().hex * 2,
        issuer="https://issuer.example",
        subject="api-role-test-subject",
        workos_session_id="api-role-test-workos-session",
        authentication_method="Password",
        auth_policy_version=workos_auth.AUTH_POLICY_VERSION,
        access_token_encrypted="test-encrypted-access-token",
        refresh_token_encrypted="test-encrypted-refresh-token",
        csrf_hash=uuid.uuid4().hex * 2,
        created_at=now,
        last_seen_at=now,
        expires_at=now.replace(year=now.year + 1),
    )
    with admin_sessions.begin() as db:
        db.add(row)

    with api_sessions.begin() as db:
        locked = db.scalar(select(OperatorSession).where(
            OperatorSession.session_id == session_id,
        ).with_for_update())
        assert locked is not None
        locked.access_token_encrypted = "rotated-access-token"
        locked.refresh_token_encrypted = "rotated-refresh-token"
        locked.last_seen_at = datetime.now(timezone.utc)
        locked.revoked_at = datetime.now(timezone.utc)

    with api_sessions() as db:
        values = db.execute(text(
            "SELECT access_token_encrypted, refresh_token_encrypted, revoked_at, "
            "authentication_method, auth_policy_version "
            "FROM operator_sessions WHERE session_id = :session_id"
        ), {"session_id": session_id}).one()
        assert values[0:2] == ("rotated-access-token", "rotated-refresh-token")
        assert values[2] is not None
        assert values[3:] == ("Password", workos_auth.AUTH_POLICY_VERSION)

    with api_sessions() as db:
        with pytest.raises(DBAPIError):
            db.execute(text(
                "UPDATE operator_sessions SET subject = 'forbidden' WHERE session_id = :session_id"
            ), {"session_id": session_id})
        db.rollback()
    with api_sessions() as db:
        with pytest.raises(DBAPIError):
            db.execute(text("DELETE FROM operator_sessions WHERE session_id = :session_id"), {
                "session_id": session_id,
            })
            db.commit()
        db.rollback()

    with runtime_sessions() as db:
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'SELECT')"
        ), {"table": f"{schema}.operator_sessions"}) is False
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'INSERT')"
        ), {"table": f"{schema}.operator_sessions"}) is False
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'UPDATE')"
        ), {"table": f"{schema}.operator_sessions"}) is False
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'DELETE')"
        ), {"table": f"{schema}.operator_sessions"}) is False
        assert db.scalar(text(
            "SELECT has_database_privilege(current_user, current_database(), 'CREATE')"
        )) is False
    denied_operations = (
        "SELECT * FROM operator_sessions FOR UPDATE",
        "INSERT INTO operator_sessions (session_id, cookie_hash, issuer, subject, "
        "workos_session_id, access_token_encrypted, refresh_token_encrypted, csrf_hash, "
        "expires_at) VALUES (:id, :cookie, 'issuer', 'subject', 'sid', 'a', 'r', :csrf, now())",
        "UPDATE operator_sessions SET revoked_at = now()",
        "DELETE FROM operator_sessions",
    )
    for statement in denied_operations:
        with runtime_sessions() as db:
            with pytest.raises(DBAPIError):
                parameters = {
                    "id": uuid.uuid4(), "cookie": uuid.uuid4().hex * 2,
                    "csrf": uuid.uuid4().hex * 2,
                } if ":id" in statement else {}
                db.execute(text(statement), parameters)

    with api_sessions() as db:
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'SELECT')"
        ), {"table": f"{schema}.operator_sessions"}) is True
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'INSERT')"
        ), {"table": f"{schema}.operator_sessions"}) is True
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'UPDATE')"
        ), {"table": f"{schema}.operator_sessions"}) is False
        assert db.scalar(text(
            "SELECT has_table_privilege(current_user, :table, 'DELETE')"
        ), {"table": f"{schema}.operator_sessions"}) is False
        assert db.scalar(text(
            "SELECT has_database_privilege(current_user, current_database(), 'CREATE')"
        )) is False
        assert db.scalar(text(
            "SELECT has_schema_privilege(current_user, :schema, 'CREATE')"
        ), {"schema": schema}) is False
        for column in (
            "access_token_encrypted", "refresh_token_encrypted", "last_seen_at", "revoked_at",
        ):
            assert db.scalar(text(
                "SELECT has_column_privilege(current_user, :table, :column, 'UPDATE')"
            ), {"table": f"{schema}.operator_sessions", "column": column}) is True
        assert db.scalar(text(
            "SELECT has_column_privilege(current_user, :table, 'subject', 'UPDATE')"
        ), {"table": f"{schema}.operator_sessions"}) is False
        assert db.scalar(text(
            "SELECT has_database_privilege(current_user, current_database(), 'CREATE')"
        )) is False
        assert db.scalar(text(
            "SELECT has_schema_privilege(current_user, :schema, 'CREATE')"
        ), {"schema": schema}) is False
        require_safe_runtime_role(
            db, expected_role="sentinelx_api", protected_tables=("operator_sessions",),
            protected_schema=schema,
        )
        assert db.scalar(text(
            "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass(:table)"
        ), {"table": f"{schema}.operator_sessions"}) == "sentinelx_migrator"

    with runtime_sessions() as db:
        require_safe_runtime_role(
            db, expected_role="sentinelx_runtime", protected_tables=("operator_sessions",),
            protected_schema=schema,
        )

    api_engine = api_sessions.kw["bind"]
    with api_sessions() as db:
        result = _persist_event(VoiceEventIn(
            event_id=f"api-role-event-{uuid.uuid4().hex}", tenant_id="api-role-tenant",
            conversation_id="api-role-conversation", agent_id="api-role-agent",
            sequence_no=1, speaker="agent", text="role separation event",
            occurred_at=now,
        ), db)
        assert result.status == "accepted"
    with api_engine.connect() as connection:
        assert connection.scalar(text("SELECT current_user")) == "sentinelx_api"


def test_api_operational_column_grants_support_row_locks_without_table_wide_update(role_schema):
    _admin_sessions, api_sessions, _runtime_sessions, _schema = role_schema
    update_columns = {
        "conversations": ("status", "first_sequence_no", "last_sequence_no", "updated_at"),
        "incidents": (
            "status", "assignee_operator_id", "version", "first_acknowledged_at",
            "first_investigated_at", "updated_at",
        ),
        "incident_case_links": ("unlinked_at",),
    }
    for table, columns in update_columns.items():
        with api_sessions() as db:
            assert db.scalar(text(
                "SELECT has_table_privilege(current_user, :table_name, 'UPDATE')"
            ), {"table_name": table}) is False
            for column in columns:
                assert db.scalar(text(
                    "SELECT has_column_privilege(current_user, :table_name, :column_name, 'UPDATE')"
                ), {"table_name": table, "column_name": column}) is True
            # PostgreSQL checks UPDATE privileges for SELECT FOR UPDATE even if
            # the relation currently has no rows in this isolated schema.
            db.execute(text(f"SELECT * FROM {table} FOR UPDATE")).all()

        forbidden_column = {
            "conversations": "tenant_id",
            "incidents": "tenant_id",
            "incident_case_links": "case_id",
        }[table]
        with api_sessions() as db:
            with pytest.raises(DBAPIError):
                db.execute(text(
                    f"UPDATE {table} SET {forbidden_column} = {forbidden_column} WHERE false"
                ))
            db.rollback()


def test_voice_event_guard_allows_api_ingestion_and_duplicate_retry(role_schema):
    _, api_sessions, _, schema = role_schema
    event = VoiceEventIn(
        event_id=uuid.uuid4().hex, tenant_id="tenant", conversation_id="conversation",
        agent_id="agent", sequence_no=1, speaker="agent", text="original",
        occurred_at=datetime.now(timezone.utc),
    )
    with api_sessions() as db:
        assert db.execute(text("SELECT session_user, current_user, current_schema()")).one() == (
            "sentinelx_api", "sentinelx_api", schema,
        )
        assert db.scalar(text("SELECT has_table_privilege('voice_events', 'INSERT')"))
        assert not db.scalar(text("SELECT has_table_privilege('voice_events', 'UPDATE, DELETE, TRUNCATE')"))
        assert not db.scalar(text("SELECT has_any_column_privilege('voice_events', 'UPDATE')"))
        assert _persist_event(event, db).status == "accepted"
    with api_sessions() as db:
        assert _persist_event(event, db).status == "duplicate"
        assert db.execute(text("SELECT event_id, text FROM voice_events")).one() == (event.event_id, "original")
        assert db.scalar(text("SELECT count(id) FROM outbox_records")) == 1


def test_api_revocation_claim_skips_locked_session_and_rejects_stale_refresh(role_schema, monkeypatch):
    from src.operators import revocations, workos_auth

    _, sessions, _, _ = role_schema
    now = datetime.now(timezone.utc)
    local_id = uuid.uuid4()
    with sessions.begin() as db:
        db.add(OperatorSession(
            session_id=local_id, cookie_hash=uuid.uuid4().hex * 2, issuer="https://issuer.example",
            subject="operator", workos_session_id="provider-session", access_token_encrypted="rotated",
            refresh_token_encrypted="replacement", csrf_hash=uuid.uuid4().hex * 2,
            created_at=now, last_seen_at=now, expires_at=now + timedelta(hours=1),
        ))
    monkeypatch.setattr(workos_auth, "SessionLocal", sessions)
    workos_auth._revoke_local_session({
        "session_id": local_id, "access_token_encrypted": "old", "refresh_token_encrypted": "old",
    }, now)
    with sessions.begin() as db:
        row = db.get(OperatorSession, local_id, with_for_update=True)
        assert row.revoked_at is None
        revocations.queue_logout(row, now)
    sent = []
    monkeypatch.setattr(revocations, "_send", sent.append)
    with sessions.begin() as db:
        assert db.get(OperatorSession, local_id, with_for_update=True).revoked_at is not None
        assert not revocations.deliver_one(sessions)
    assert revocations.deliver_one(sessions)
    assert not revocations.deliver_one(sessions)
    assert sent == ["provider-session"]


def test_postgres_concurrent_validation_cannot_authorize_after_logout_commits(
    role_schema, monkeypatch
):
    """Exercise row-lock fencing between token validation and local logout."""
    admin_sessions, api_sessions, _runtime_sessions, _schema = role_schema
    issuer = "https://issuer.example"
    subject = f"mfa-race-{uuid.uuid4().hex}"
    opaque = uuid.uuid4().hex
    csrf = uuid.uuid4().hex
    session_id = uuid.uuid4()
    now = datetime.now(timezone.utc)

    with admin_sessions.begin() as db:
        db.add(OperatorIdentity(issuer=issuer, subject=subject, is_active=True))
    with api_sessions.begin() as db:
        db.add(
            OperatorSession(
                session_id=session_id,
                cookie_hash=workos_auth._digest(opaque),
                issuer=issuer,
                subject=subject,
                workos_session_id="mfa-race-workos-session",
                authentication_method="Password",
                auth_policy_version=workos_auth.AUTH_POLICY_VERSION,
                access_token_encrypted="encrypted:access-token",
                refresh_token_encrypted="encrypted:refresh-token",
                csrf_hash=workos_auth._digest(csrf),
                created_at=now,
                last_seen_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )

    monkeypatch.setattr(workos_auth, "SessionLocal", api_sessions)
    monkeypatch.setattr(settings, "app_env", "staging")
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "allowed_origins", "https://console.sentinelx.example")

    class TestCipher:
        def decrypt(self, _value):
            return b"access-token"

    monkeypatch.setattr(workos_auth, "_fernet", lambda: TestCipher())
    token_validation_started = threading.Event()
    allow_token_validation_to_finish = threading.Event()

    def validate(_token):
        token_validation_started.set()
        if not allow_token_validation_to_finish.wait(timeout=10):
            raise AssertionError("test did not release the token-validation checkpoint")
        return {"iss": issuer, "sub": subject, "sid": "mfa-race-workos-session"}

    monkeypatch.setattr(workos_auth, "_validate_access_token", validate)
    app = SimpleNamespace(state=SimpleNamespace(redis_client=None))
    get_request = Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": "/api/v1/operator/auth/session",
            "raw_path": b"/api/v1/operator/auth/session",
            "query_string": b"",
            "server": ("sentinelx.example", 443),
            "client": ("127.0.0.1", 40000),
            "headers": [(b"cookie", f"sentinelx_session={opaque}".encode())],
            "app": app,
        }
    )

    def validate_session():
        try:
            workos_auth._load_session(get_request)
            return None
        except Exception as exc:  # Return across the thread boundary for assertion.
            return exc

    def post_request():
        return Request(
            {
                "type": "http",
                "http_version": "1.1",
                "method": "POST",
                "scheme": "https",
                "path": "/api/v1/operator/auth/logout",
                "raw_path": b"/api/v1/operator/auth/logout",
                "query_string": b"",
                "server": ("sentinelx.example", 443),
                "client": ("127.0.0.1", 40001),
                "app": app,
                "headers": [
                    (b"cookie", f"sentinelx_session={opaque}; sentinelx_csrf={csrf}".encode()),
                    (b"origin", b"https://console.sentinelx.example"),
                    (b"x-csrf-token", csrf.encode()),
                ],
            }
        )

    monkeypatch.setattr(workos_auth, "deliver_one", lambda *_args, **_kwargs: False)
    try:
        with ThreadPoolExecutor(max_workers=1) as executor:
            validation = executor.submit(validate_session)
            assert token_validation_started.wait(
                timeout=10
            ), "validation never reached the token checkpoint"
            response = Response()
            workos_auth.logout(post_request(), response)
            assert response.status_code == 204
            allow_token_validation_to_finish.set()
            error = validation.result(timeout=10)
        assert isinstance(error, workos_auth.HTTPException)
        assert error.status_code == 401
        with admin_sessions() as db:
            row = db.get(OperatorSession, session_id)
            assert row is not None and row.revoked_at is not None
            assert row.access_token_encrypted == "revoked"
    finally:
        allow_token_validation_to_finish.set()


def test_retention_skips_concurrent_logout_and_competing_batch(role_schema):
    from src.operators import session_retention as retention
    from src.operators.revocations import queue_logout
    from src.operators.session_keys import SessionKeys

    url = os.getenv("TEST_SESSION_RETENTION_DATABASE_URL")
    if not url:
        pytest.skip("requires disposable TEST_SESSION_RETENTION_DATABASE_URL")
    admin, api, _, schema = role_schema
    engine = _role_engine(url, retention.ROLE)
    install_test_search_path(engine, schema)
    try:
        with admin.begin() as db:
            db.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO sentinelx_session_retention'))
            db.execute(text(
                'GRANT SELECT (session_id, expires_at, revoked_at, refresh_token_encrypted), '
                'UPDATE (access_token_encrypted, refresh_token_encrypted) '
                f'ON "{schema}".operator_sessions TO sentinelx_session_retention'
            ))
        now = datetime.now(timezone.utc)
        old = now - timedelta(days=30)
        ids = [uuid.uuid4(), uuid.uuid4()]
        keys = SessionKeys("x" * 32)
        with api.begin() as db:
            for local_id in ids:
                db.add(OperatorSession(
                    session_id=local_id, cookie_hash=uuid.uuid4().hex * 2, csrf_hash=uuid.uuid4().hex * 2,
                    issuer="https://issuer.example", subject="operator", workos_session_id=uuid.uuid4().hex,
                    access_token_encrypted=keys.encrypt(b"access").decode(),
                    refresh_token_encrypted=keys.encrypt(b"refresh").decode(),
                    created_at=old, last_seen_at=old, expires_at=old + timedelta(days=1),
                ))
        with api.begin() as db:
            row = db.get(OperatorSession, ids[0], with_for_update=True)
            queue_logout(row, now)
            db.flush()
            with engine.begin() as first:
                retention._verify_target(first, "sentinelx_test", schema=schema)
                assert retention._batch(first, retention_days=7)["count"] == 2
                assert retention._batch(first, retention_days=7, execute=True)["count"] == 1
                with engine.begin() as second:
                    assert retention._batch(second, retention_days=7, execute=True)["count"] == 0
        with engine.begin() as conn:
            assert retention._batch(conn, retention_days=7, execute=True)["count"] == 0
        with api() as db:
            assert db.get(OperatorSession, ids[0]).refresh_token_encrypted.startswith("revoke:v1:")
            assert db.get(OperatorSession, ids[1]).refresh_token_encrypted == retention.CLEARED
    finally:
        engine.dispose()
