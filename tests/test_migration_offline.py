"""Offline Alembic generation test; no database connection is used."""

from io import StringIO

import pytest

pytest.importorskip("alembic", reason="Alembic is required for offline migration generation")
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402


def test_offline_upgrade_emits_fresh_schema_sql(monkeypatch):
    from src.db import migration_engine

    monkeypatch.setattr(
        migration_engine,
        "create_migration_engine",
        lambda: (_ for _ in ()).throw(AssertionError("offline mode must not create an engine")),
    )
    config = Config("alembic.ini")
    output = StringIO()
    config.output_buffer = output
    command.upgrade(config, "head", sql=True)
    generated = output.getvalue()
    assert "CREATE TABLE voice_events" in generated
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
