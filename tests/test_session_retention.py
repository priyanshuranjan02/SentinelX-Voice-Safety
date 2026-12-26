"""Synthetic SQLite eligibility tests. PostgreSQL locking needs the role fixture."""

from datetime import timedelta
from uuid import uuid4

from cryptography.fernet import Fernet
import pytest
from sqlalchemy import MetaData, create_engine, func, select

from src.db.models import OperatorSession
from src.operators import session_retention as retention
from src.operators.session_keys import SessionKeys


@pytest.fixture
def store():
    engine = create_engine("sqlite://")
    try:
        with engine.connect() as conn:
            table = OperatorSession.__table__.to_metadata(MetaData())
            table.c.created_at.server_default = table.c.last_seen_at.server_default = None
            table.create(conn)
            conn.connection.driver_connection.create_function("CURRENT_TIMESTAMP", 0, lambda: "2026-12-01 00:00:00")
            yield conn
            conn.rollback()
    finally:
        engine.dispose()


def _seed(conn, expires, revoked=None, marker=None):
    table = OperatorSession.__table__
    session_id = uuid4()
    old = expires - timedelta(days=90)
    enc = SessionKeys("s" * 32)
    conn.execute(table.insert().values(
        session_id=session_id, cookie_hash=uuid4().hex * 2, csrf_hash=uuid4().hex * 2,
        issuer="https://issuer.example", subject="operator", workos_session_id="provider",
        access_token_encrypted=enc.encrypt(b"access").decode(),
        refresh_token_encrypted=marker or enc.encrypt(b"refresh").decode(),
        created_at=old, last_seen_at=old, expires_at=expires, revoked_at=revoked,
    ))
    return session_id


def _snapshot(conn):
    return {row.session_id: dict(row._mapping) for row in conn.execute(select(OperatorSession.__table__))}


def test_expiry_revocation_boundary_dry_run_and_repeat(store):
    now = store.scalar(select(func.current_timestamp()))
    cutoff = now - timedelta(days=7)
    future = now + timedelta(days=1)
    legacy = Fernet(Fernet.generate_key()).encrypt(b"refresh").decode()
    expired = _seed(store, cutoff, marker=legacy)
    revoked = _seed(store, future, cutoff)
    _seed(store, cutoff + timedelta(microseconds=1))
    _seed(store, future)  # Idle alone is insufficient.
    _seed(store, cutoff, cutoff + timedelta(seconds=1))
    before = _snapshot(store)
    summary = retention._batch(store, retention_days=7)
    assert summary["mode"] == "dry-run" and summary["count"] == 2
    assert _snapshot(store) == before
    assert set(summary) == {"mode", "count", "batch_size", "retention_days", "cutoff"}
    for expected in (1, 1, 0):
        result = retention._batch(store, retention_days=7, execute=True, batch_size=1)
        assert result["count"] == expected
    for key in (expired, revoked):
        before[key].update(access_token_encrypted=retention.CLEARED, refresh_token_encrypted=retention.CLEARED)
    assert _snapshot(store) == before


def test_revocation_and_unknown_markers_are_never_rewritten(store):
    old = store.scalar(select(func.current_timestamp())) - timedelta(days=20)
    for marker in ("revoke:v1:00000000000000000000:0", "revoke:v1:99999999999999999999:2",
                   "revocation-failed", "revocation-complete", "revoke:v2:unknown", "unrecognized"):
        _seed(store, old, old, marker)
        _seed(store, old, None, marker)
    before = _snapshot(store)
    assert retention._batch(store, retention_days=1, execute=True)["count"] == 0
    assert _snapshot(store) == before


@pytest.mark.parametrize("args", [[], ["--retention-days", "0"], ["--retention-days", "-1"]])
def test_retention_threshold_required_before_connection(monkeypatch, args):
    monkeypatch.setattr(retention, "create_engine", lambda *_a, **_k: pytest.fail("connection attempted"))
    with pytest.raises(SystemExit) as error:
        retention.main(["--database", "sentinelx_test", "--execute", *args])
    assert error.value.code == 2


@pytest.mark.parametrize("name", ["sentinelx_api", "sentinelx_runtime", "sentinelx_migrator"])
def test_no_application_or_migrator_connection(monkeypatch, name):
    monkeypatch.setenv("SESSION_RETENTION_DATABASE_URL", f"postgresql+psycopg://{name}@localhost/sentinelx_test")
    monkeypatch.setattr(retention, "create_engine", lambda *_a, **_k: pytest.fail("connection attempted"))
    with pytest.raises(SystemExit) as error:
        retention.main(["--database", "sentinelx_test", "--retention-days", "7"])
    assert error.value.code == 1


def test_postgres_batch_compiles_to_bounded_locking_update_only():
    from datetime import datetime, timezone
    from unittest.mock import Mock
    from sqlalchemy.dialects import postgresql

    conn = Mock()
    conn.scalar.return_value = datetime.now(timezone.utc)
    conn.execute.return_value.rowcount = 1
    retention._batch(conn, retention_days=7, execute=True, batch_size=1)
    statement = conn.execute.call_args.args[0]
    sql = str(statement.compile(dialect=postgresql.dialect()))
    assert sql.startswith("UPDATE operator_sessions SET access_token_encrypted=")
    assert "FOR UPDATE SKIP LOCKED" in sql and "LIMIT" in sql
    assert sql.count("coalesce(operator_sessions.revoked_at, operator_sessions.expires_at)") >= 2
    assert sql.count("refresh_token_encrypted ~") == 2
    assert "DELETE" not in sql and "cookie_hash" not in sql and "operator_access_events" not in sql
