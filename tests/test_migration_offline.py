"""Offline Alembic generation test; no database connection is used."""

from contextlib import nullcontext
from io import StringIO

import pytest
from pydantic import SecretStr
from sqlalchemy.engine import make_url

pytest.importorskip("alembic", reason="Alembic is required for offline migration generation")
from alembic import command, context  # noqa: E402
from alembic.config import Config  # noqa: E402


def _config():
    config = Config("alembic.ini")
    config.output_buffer = StringIO()
    return config


@pytest.mark.parametrize(
    "configured_url",
    [
        None,
        "postgresql+psycopg://sentinelx_runtime:secret@localhost/sentinelx",
        "postgresql+psycopg://sentinelx_api:secret@localhost/sentinelx",
        "postgresql+psycopg://sentinelx_admin:secret@localhost/sentinelx",
        "sqlite:///sentinelx.db",
    ],
    ids=["missing-url", "runtime-role", "api-role", "admin-role", "non-postgresql"],
)
def test_offline_alembic_rejects_missing_or_wrong_identity_before_migrations(
    monkeypatch, configured_url
):
    from src.core.config import settings

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr(configured_url) if configured_url is not None else None,
    )

    def migrations_must_not_run():
        raise AssertionError("context.run_migrations must not run for invalid configuration")

    monkeypatch.setattr(context, "run_migrations", migrations_must_not_run)
    with pytest.raises(RuntimeError, match="MIGRATION_DATABASE_URL"):
        command.upgrade(_config(), "head", sql=True)


def test_offline_alembic_accepts_migrator_and_runs_without_database_connection(monkeypatch):
    from src.core.config import settings
    from src.db import migration_engine

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    monkeypatch.setattr(
        migration_engine,
        "create_migration_engine",
        lambda: (_ for _ in ()).throw(AssertionError("offline mode must not create an engine")),
    )
    config = _config()
    output = config.output_buffer
    command.upgrade(config, "head", sql=True)
    generated = output.getvalue()
    assert (
        "CREATE INDEX ix_dead_letter_event_error ON consumer_dead_letters (event_id, error_class)"
        in generated
    )
    assert "CREATE TABLE voice_events" in generated
    assert "CREATE FUNCTION sentinelx_reject_voice_event_mutation() RETURNS trigger" in generated
    assert (
        "CREATE TRIGGER trg_voice_events_append_only BEFORE UPDATE OR DELETE ON voice_events "
        "FOR EACH ROW EXECUTE FUNCTION sentinelx_reject_voice_event_mutation()"
    ) in generated
    assert "CREATE TABLE outbox_records" in generated
    assert "CREATE TABLE conversations" in generated
    assert "CREATE TABLE policy_versions" in generated
    assert "ADD COLUMN schema_version" in generated
    assert "AT TIME ZONE 'UTC'" in generated
    assert "|| o.payload" in generated
    assert "0002_event_conversation_v1" in generated
    assert "0003_policy_registry_v1" in generated
    assert "CREATE TRIGGER trg_policy_versions_immutable" in generated
    assert "CREATE TABLE processing_receipts" in generated
    assert "CREATE TABLE evaluation_runs" in generated
    assert "CREATE TABLE consumer_dead_letters" in generated
    assert "CREATE TRIGGER trg_evaluation_runs_append_only" in generated
    assert "CREATE TABLE structured_facts" in generated
    assert "CREATE TABLE producer_credentials" in generated
    assert "trg_producer_credentials_lifecycle" in generated
    assert "fk_structured_facts_producer_credential" in generated
    assert "0005_consumer_history_hardening" in generated
    assert "0007_producer_authentication" in generated
    assert "CREATE TABLE conversation_evaluation_replays" in generated
    assert "CREATE TABLE conversation_evaluation_replay_facts" in generated
    assert "trg_conversation_evaluation_replays_append_only" in generated
    assert "0008_fact_evaluation_replay" in generated
    assert "ALTER TABLE operator_sessions ADD COLUMN authentication_method VARCHAR(64)" in generated
    assert "ALTER TABLE operator_sessions ADD COLUMN auth_policy_version VARCHAR(64)" in generated
    assert "UPDATE operator_sessions SET authentication_method" not in generated
    assert "UPDATE operator_sessions SET auth_policy_version" not in generated


@pytest.mark.parametrize("username", ["sentinelx_runtime", "sentinelx_api", "sentinelx_admin"])
def test_injected_online_connection_rejects_wrong_identity_before_migrations(monkeypatch, username):
    from src.core.config import settings

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    migration_executed = False

    def migrations_must_not_run():
        nonlocal migration_executed
        migration_executed = True

    monkeypatch.setattr(context, "run_migrations", migrations_must_not_run)
    connection = _InjectedConnection(
        f"postgresql+psycopg://{username}:secret@localhost/sentinelx"
    )
    config = _config()
    config.attributes["connection"] = connection

    with pytest.raises(RuntimeError, match="Alembic connection must use PostgreSQL role"):
        command.upgrade(config, "head")
    assert not migration_executed


def test_injected_online_connection_requires_explicit_migration_url(monkeypatch):
    from src.core.config import settings

    monkeypatch.setattr(settings, "migration_database_url", None)
    config = _config()
    config.attributes["connection"] = _InjectedConnection(
        "postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"
    )

    with pytest.raises(RuntimeError, match="MIGRATION_DATABASE_URL"):
        command.upgrade(config, "head")


def test_injected_online_connection_accepts_migrator_and_runs_migrations(monkeypatch):
    from src.core.config import settings

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    calls = {"configured": False, "migrations": False}
    monkeypatch.setattr(context, "configure", lambda **_kwargs: calls.__setitem__("configured", True))
    monkeypatch.setattr(context, "begin_transaction", nullcontext)
    monkeypatch.setattr(context, "run_migrations", lambda: calls.__setitem__("migrations", True))
    config = _config()
    config.attributes["connection"] = _InjectedConnection(
        "postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx",
        actual_role="sentinelx_migrator",
    )

    command.upgrade(config, "head")

    assert calls == {"configured": True, "migrations": True}


@pytest.mark.parametrize("actual_role", ["sentinelx_admin", "sentinelx_runtime"])
def test_injected_online_connection_rejects_mismatched_authenticated_role_before_migrations(
    monkeypatch, actual_role
):
    from src.core.config import settings

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    migrations_called = False

    def migrations_must_not_run():
        nonlocal migrations_called
        migrations_called = True

    monkeypatch.setattr(context, "run_migrations", migrations_must_not_run)
    config = _config()
    config.attributes["connection"] = _InjectedConnection(
        "postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx",
        actual_role=actual_role,
    )

    with pytest.raises(RuntimeError, match="must authenticate as PostgreSQL role"):
        command.upgrade(config, "head")
    assert not migrations_called


def test_injected_online_connection_rejects_different_session_user_before_migrations(monkeypatch):
    from src.core.config import settings

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    migrations_called = False

    def migrations_must_not_run():
        nonlocal migrations_called
        migrations_called = True

    monkeypatch.setattr(context, "run_migrations", migrations_must_not_run)
    config = _config()
    config.attributes["connection"] = _InjectedConnection(
        "postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx",
        actual_role="sentinelx_migrator",
        session_role="sentinelx_admin",
    )

    with pytest.raises(RuntimeError, match="must authenticate as PostgreSQL role"):
        command.upgrade(config, "head")
    assert not migrations_called


def test_injected_online_connection_identity_query_failure_fails_closed(monkeypatch):
    from src.core.config import settings

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    migrations_called = False

    def migrations_must_not_run():
        nonlocal migrations_called
        migrations_called = True

    monkeypatch.setattr(context, "run_migrations", migrations_must_not_run)
    config = _config()
    config.attributes["connection"] = _InjectedConnection(
        "postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx",
        query_error=RuntimeError("sensitive database details"),
    )

    with pytest.raises(RuntimeError, match="Unable to verify authenticated PostgreSQL role"):
        command.upgrade(config, "head")
    assert not migrations_called


def test_injected_online_connection_identity_query_without_row_fails_closed(monkeypatch):
    from src.core.config import settings

    monkeypatch.setattr(
        settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    migrations_called = False

    def migrations_must_not_run():
        nonlocal migrations_called
        migrations_called = True

    monkeypatch.setattr(context, "run_migrations", migrations_must_not_run)
    config = _config()
    config.attributes["connection"] = _InjectedConnection(
        "postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx",
        result_error=RuntimeError("no row returned"),
    )

    with pytest.raises(RuntimeError, match="Unable to verify authenticated PostgreSQL role"):
        command.upgrade(config, "head")
    assert not migrations_called


class _InjectedEngine:
    def __init__(self, url):
        self.url = make_url(url)


class _InjectedConnection:
    def __init__(self, url, *, actual_role=None, session_role=None, query_error=None, result_error=None):
        self.engine = _InjectedEngine(url)
        self.actual_role = actual_role or self.engine.url.username
        self.session_role = session_role or self.actual_role
        self.query_error = query_error
        self.result_error = result_error

    def get_transaction(self):
        return None

    def execute(self, statement):
        assert str(statement) == "SELECT session_user, current_user"
        if self.query_error is not None:
            raise self.query_error
        return _InjectedResult(self.session_role, self.actual_role, self.result_error)


class _InjectedResult:
    def __init__(self, session_role, effective_role, result_error=None):
        self.session_role = session_role
        self.effective_role = effective_role
        self.result_error = result_error

    def one(self):
        if self.result_error is not None:
            raise self.result_error
        return self.session_role, self.effective_role
