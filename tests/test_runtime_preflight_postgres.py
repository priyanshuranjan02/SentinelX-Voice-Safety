"""Live role and ownership checks for the shared startup preflight."""

from __future__ import annotations

import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from postgres_test_support import validate_test_database_url
from src.core.config import settings
from src.db import runtime_preflight
from src.operators.access import (
    UnsafeIntegrityObjectOwnership,
    UnsafeRuntimeDatabaseRole,
    require_migrator_owned_integrity_tables,
    require_safe_runtime_role,
)

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
TEST_RUNTIME_DATABASE_URL = os.getenv("TEST_RUNTIME_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL or not TEST_RUNTIME_DATABASE_URL,
    reason="requires TEST_DATABASE_URL and TEST_RUNTIME_DATABASE_URL for disposable sentinelx_test",
)


def _validated_url(value: str, *, expected_role: str):
    url = validate_test_database_url(
        value,
        settings.database_url,
        required_database="sentinelx_test",
    )
    if url.username != expected_role:
        pytest.fail(f"configured PostgreSQL test URL must use {expected_role}")
    return url


@pytest.fixture
def live_preflight_connections(monkeypatch):
    admin_url = _validated_url(TEST_DATABASE_URL, expected_role="sentinelx_admin")
    runtime_url = _validated_url(TEST_RUNTIME_DATABASE_URL, expected_role="sentinelx_runtime")
    admin_engine = create_engine(admin_url, connect_args={"connect_timeout": 5})
    runtime_engine = create_engine(runtime_url, connect_args={"connect_timeout": 5})
    runtime_sessions = sessionmaker(bind=runtime_engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(runtime_preflight.settings, "require_safe_runtime_role", True)
    monkeypatch.setattr(runtime_preflight, "SessionLocal", runtime_sessions)
    try:
        yield admin_engine, runtime_engine
    finally:
        runtime_engine.dispose()
        admin_engine.dispose()


def test_live_runtime_connection_passes_shared_preflight(live_preflight_connections):
    _admin_engine, runtime_engine = live_preflight_connections
    with runtime_engine.connect() as connection:
        assert connection.scalar(text("SELECT current_user")) == "sentinelx_runtime"

    runtime_preflight.preflight_runtime_database()


def test_live_admin_connection_is_rejected_by_shared_preflight(
    live_preflight_connections, monkeypatch
):
    admin_engine, _runtime_engine = live_preflight_connections
    admin_sessions = sessionmaker(bind=admin_engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(runtime_preflight, "SessionLocal", admin_sessions)
    with admin_engine.connect() as connection:
        assert connection.scalar(text("SELECT current_user")) == "sentinelx_admin"

    with pytest.raises(UnsafeRuntimeDatabaseRole, match="must use role sentinelx_runtime"):
        runtime_preflight.preflight_runtime_database()


def test_live_preflight_rejects_runtime_ownership_in_unique_temporary_schema(
    live_preflight_connections,
):
    admin_engine, runtime_engine = live_preflight_connections
    schema = f"sx_preflight_{uuid.uuid4().hex}"
    schema_created = False
    quoted_schema = f'"{schema}"'
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f"CREATE SCHEMA {quoted_schema}"))
            schema_created = True
            connection.execute(text(
                f"CREATE TABLE {quoted_schema}.runtime_ownership_probe (id integer PRIMARY KEY)"
            ))
            connection.execute(text(
                f"GRANT USAGE ON SCHEMA {quoted_schema} TO sentinelx_runtime"
            ))
            connection.execute(text(
                f"GRANT CREATE ON SCHEMA {quoted_schema} TO sentinelx_runtime"
            ))
            connection.execute(text(
                f"ALTER TABLE {quoted_schema}.runtime_ownership_probe OWNER TO sentinelx_runtime"
            ))
            connection.execute(text(
                f"REVOKE CREATE ON SCHEMA {quoted_schema} FROM sentinelx_runtime"
            ))

        with runtime_engine.connect() as connection:
            assert connection.scalar(text("SELECT current_user")) == "sentinelx_runtime"
            with pytest.raises(
                UnsafeRuntimeDatabaseRole,
                match="runtime database role owns or cannot resolve protected table runtime_ownership_probe",
            ):
                require_safe_runtime_role(
                    connection,
                    protected_tables=("runtime_ownership_probe",),
                    protected_schema=schema,
                    expected_role="sentinelx_runtime",
                )
    finally:
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f"DROP SCHEMA IF EXISTS {quoted_schema} CASCADE"))


@pytest.mark.parametrize(
    ("function_owner", "attached_to_expected", "trigger_mode", "accepted"),
    [
        ("sentinelx_runtime", True, "ENABLE", False),
        ("sentinelx_migrator", False, "ENABLE", False),
        ("sentinelx_migrator", True, "DISABLE", False),
        ("sentinelx_migrator", True, "ENABLE REPLICA", False),
        ("sentinelx_migrator", True, "ENABLE", True),
        ("sentinelx_migrator", True, "ENABLE ALWAYS", True),
    ],
    ids=("application-owned", "misattached", "disabled", "replica-only", "enabled", "always"),
)
def test_live_preflight_checks_protected_trigger_function_owner_and_attachment(
    live_preflight_connections, function_owner, attached_to_expected, trigger_mode, accepted
):
    """Exercise real catalogs using only objects in a disposable unique schema."""
    admin_engine, _runtime_engine = live_preflight_connections
    schema = f"sx_integrity_{uuid.uuid4().hex}"
    quoted_schema = f'"{schema}"'
    schema_created = False
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f"CREATE SCHEMA {quoted_schema}"))
            schema_created = True
            connection.execute(text(
                f"GRANT USAGE, CREATE ON SCHEMA {quoted_schema} "
                "TO sentinelx_migrator, sentinelx_runtime"
            ))
            connection.execute(text(
                f"CREATE TABLE {quoted_schema}.ownership_probe (id integer PRIMARY KEY)"
            ))
            connection.execute(text(
                f"CREATE TABLE {quoted_schema}.other_probe (id integer PRIMARY KEY)"
            ))
            connection.execute(text(
                f"ALTER TABLE {quoted_schema}.ownership_probe OWNER TO sentinelx_migrator"
            ))
            connection.execute(text(
                f"CREATE FUNCTION {quoted_schema}.guard_probe() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$"
            ))
            connection.execute(text(
                f"ALTER FUNCTION {quoted_schema}.guard_probe() OWNER TO {function_owner}"
            ))
            if attached_to_expected:
                attached_table = "ownership_probe"
            else:
                attached_table = "other_probe"
            connection.execute(text(
                f"CREATE TRIGGER guard_probe_trigger BEFORE INSERT ON "
                f"{quoted_schema}.{attached_table} FOR EACH ROW "
                f"EXECUTE FUNCTION {quoted_schema}.guard_probe()"
            ))
            connection.execute(text(
                f"ALTER TABLE {quoted_schema}.{attached_table} {trigger_mode} TRIGGER guard_probe_trigger"
            ))
            assert connection.scalar(text(
                "SELECT tgenabled FROM pg_trigger WHERE tgrelid = to_regclass(:relation) "
                "AND tgname = 'guard_probe_trigger'"
            ), {"relation": f"{schema}.{attached_table}"}) == {
                "DISABLE": "D", "ENABLE REPLICA": "R", "ENABLE": "O", "ENABLE ALWAYS": "A",
            }[trigger_mode]

        with admin_engine.connect() as connection:
            def check_ownership():
                require_migrator_owned_integrity_tables(
                    connection,
                    tables=("ownership_probe",),
                    sequences=(),
                    trigger_functions=(("guard_probe", "ownership_probe"),),
                    schema=schema,
                )

            if accepted:
                check_ownership()
            else:
                with pytest.raises(UnsafeIntegrityObjectOwnership):
                    check_ownership()
    finally:
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f"DROP SCHEMA IF EXISTS {quoted_schema} CASCADE"))
