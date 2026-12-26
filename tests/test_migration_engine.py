"""Mocked check that Alembic uses an isolated connection policy."""

import pytest
from sqlalchemy import create_engine as sqlalchemy_create_engine
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool
from pydantic import SecretStr

from src.db import migration_engine


def test_migration_engine_uses_nullpool_and_only_connect_timeout(monkeypatch):
    captured = {}

    class FakeEngine:
        pass

    def fake_create_engine(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeEngine()

    monkeypatch.setattr(migration_engine, "create_engine", fake_create_engine)
    monkeypatch.setattr(
        migration_engine.settings,
        "migration_database_url",
        SecretStr("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"),
    )
    engine = migration_engine.create_migration_engine()
    assert isinstance(engine, FakeEngine)
    assert captured["poolclass"] is NullPool
    assert captured["connect_args"] == {"connect_timeout": migration_engine.settings.migration_connect_timeout_seconds}
    assert "options" not in captured["connect_args"]
    assert captured["url"] == make_url(
        "postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx"
    )


@pytest.mark.parametrize(
    "username",
    ["sentinelx_runtime", "sentinelx_api", "sentinelx_admin"],
)
def test_migration_engine_rejects_non_migrator_before_opening_engine(monkeypatch, username):
    engine_opened = False

    def fail_if_engine_is_opened(*_args, **_kwargs):
        nonlocal engine_opened
        engine_opened = True
        raise AssertionError("create_engine must not be called for a non-migrator URL")

    monkeypatch.setattr(migration_engine, "create_engine", fail_if_engine_is_opened)
    monkeypatch.setattr(
        migration_engine.settings,
        "migration_database_url",
        SecretStr(f"postgresql+psycopg://{username}:secret@localhost/sentinelx"),
    )

    with pytest.raises(RuntimeError, match="sentinelx_migrator"):
        migration_engine.create_migration_engine()
    assert not engine_opened


def test_migration_engine_rejects_non_postgresql_url(monkeypatch):
    monkeypatch.setattr(
        migration_engine.settings,
        "migration_database_url",
        SecretStr("sqlite:///sentinelx.db"),
    )
    with pytest.raises(RuntimeError, match="PostgreSQL role sentinelx_migrator"):
        migration_engine.create_migration_engine()


def test_programmatic_alembic_connection_requires_migrator_identity():
    class FakeEngine:
        def __init__(self, url):
            self.url = make_url(url)

    class FakeConnection:
        def __init__(self, url):
            self.engine = FakeEngine(url)

        def get_transaction(self):
            return None

        def execute(self, _statement):
            return FakeResult(self.engine.url.username)

    class FakeResult:
        def __init__(self, role):
            self.role = role

        def one(self):
            return self.role, self.role

    migration_engine.validate_migration_connection(
        FakeConnection("postgresql+psycopg://sentinelx_migrator:secret@localhost/sentinelx")
    )
    for username in ("sentinelx_runtime", "sentinelx_api", "sentinelx_admin"):
        with pytest.raises(RuntimeError, match="Alembic connection must use PostgreSQL role"):
            migration_engine.validate_migration_connection(
                FakeConnection(f"postgresql+psycopg://{username}:secret@localhost/sentinelx")
            )


def test_migration_engine_never_falls_back_to_runtime_url(monkeypatch):
    monkeypatch.setattr(migration_engine.settings, "migration_database_url", None)

    try:
        migration_engine.create_migration_engine()
    except RuntimeError as exc:
        assert "no runtime URL fallback" in str(exc)
    else:
        raise AssertionError("migration engine accepted a missing migration URL")


def _sqlite_migration_engine(monkeypatch, tmp_path):
    database_path = tmp_path / "migration-lifecycle.sqlite"
    monkeypatch.setattr(
        migration_engine.settings,
        "migration_database_url",
        SecretStr(f"sqlite:///{database_path}"),
    )
    monkeypatch.setattr(migration_engine, "validate_migration_database_url", make_url)

    def create_sqlite_engine(url, **kwargs):
        # PostgreSQL's connect_timeout option is not a SQLite option.
        kwargs.pop("connect_args", None)
        return sqlalchemy_create_engine(url, **kwargs)

    monkeypatch.setattr(migration_engine, "create_engine", create_sqlite_engine)
    engine = migration_engine.create_migration_engine()

    @event.listens_for(engine, "before_cursor_execute", retval=True)
    def emulate_postgres_identity(_conn, _cursor, statement, parameters, _context, _many):
        if statement == "SELECT session_user, current_user":
            statement = "SELECT 'sentinelx_migrator', 'sentinelx_migrator'"
        return statement, parameters

    return engine


def test_fresh_engine_connection_has_no_transaction_after_identity_validation(monkeypatch, tmp_path):
    engine = _sqlite_migration_engine(monkeypatch, tmp_path)
    try:
        with engine.connect() as connection:
            assert not connection.in_transaction()
            migration_engine.validate_migration_connection(connection)
            assert not connection.in_transaction()
    finally:
        engine.dispose()


def test_engine_created_migration_commits_and_rolls_back_failures(monkeypatch, tmp_path):
    from alembic.runtime.migration import MigrationContext

    engine = _sqlite_migration_engine(monkeypatch, tmp_path)
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE migration_items (value INTEGER NOT NULL)"))

        with engine.connect() as connection:
            migration_engine.validate_migration_connection(connection)
            migration_context = MigrationContext.configure(
                connection=connection, opts={"transactional_ddl": True}
            )
            with migration_context.begin_transaction():
                connection.execute(text("INSERT INTO migration_items (value) VALUES (1)"))

        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM migration_items")) == 1

        with engine.connect() as connection:
            migration_engine.validate_migration_connection(connection)
            migration_context = MigrationContext.configure(
                connection=connection, opts={"transactional_ddl": True}
            )
            with pytest.raises(RuntimeError, match="simulated migration failure"):
                with migration_context.begin_transaction():
                    connection.execute(text("INSERT INTO migration_items (value) VALUES (2)"))
                    raise RuntimeError("simulated migration failure")

        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM migration_items")) == 1
    finally:
        engine.dispose()


def test_injected_connection_validation_preserves_caller_transaction(monkeypatch, tmp_path):
    engine = _sqlite_migration_engine(monkeypatch, tmp_path)
    try:
        with engine.begin() as connection:
            connection.execute(text("CREATE TABLE caller_items (value INTEGER NOT NULL)"))

        with engine.connect() as connection:
            caller_transaction = connection.begin()
            connection.execute(text("INSERT INTO caller_items (value) VALUES (7)"))
            migration_engine.validate_migration_connection(connection)

            assert connection.get_transaction() is caller_transaction
            assert caller_transaction.is_active
            with engine.connect() as observer:
                assert observer.scalar(text("SELECT count(*) FROM caller_items")) == 0

            caller_transaction.rollback()

        with engine.connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM caller_items")) == 0
    finally:
        engine.dispose()
