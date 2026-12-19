"""Live API/worker role isolation on an Alembic-migrated disposable schema."""

from __future__ import annotations

from datetime import datetime, timezone
import os
import uuid

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.db.models import OperatorSession
from src.operators.access import require_safe_runtime_role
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
            "SELECT access_token_encrypted, refresh_token_encrypted, revoked_at "
            "FROM operator_sessions WHERE session_id = :session_id"
        ), {"session_id": session_id}).one()
        assert values[0:2] == ("rotated-access-token", "rotated-refresh-token")
        assert values[2] is not None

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
