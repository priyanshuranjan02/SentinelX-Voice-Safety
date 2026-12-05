"""Mocked check that Alembic uses an isolated connection policy."""

from sqlalchemy.pool import NullPool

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
    engine = migration_engine.create_migration_engine()
    assert isinstance(engine, FakeEngine)
    assert captured["poolclass"] is NullPool
    assert captured["connect_args"] == {"connect_timeout": migration_engine.settings.migration_connect_timeout_seconds}
    assert "options" not in captured["connect_args"]
