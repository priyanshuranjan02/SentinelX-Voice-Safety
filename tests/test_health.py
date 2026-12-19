from types import SimpleNamespace
import asyncio

import pytest
from fastapi import FastAPI
from fastapi import HTTPException
from sqlalchemy.exc import OperationalError

from src.api.routes.health import liveness, readiness
from src import main as main_module


def test_liveness():
    response = liveness()
    assert response["status"] == "alive"


class FakeDB:
    def __init__(self, error=None):
        self.error = error

    def execute(self, _statement):
        if self.error:
            raise self.error


class FakeRedis:
    def __init__(self, error=None):
        self.error = error
        self.pings = 0

    def ping(self):
        self.pings += 1
        if self.error:
            raise self.error


def request_for(redis_client):
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(redis_client=redis_client)))


def test_readiness_returns_200_with_both_dependencies():
    redis_client = FakeRedis()
    response = readiness(request_for(redis_client), FakeDB())
    assert response == {"status": "ready", "dependencies": {"postgres": "ok", "redis": "ok"}}
    assert redis_client.pings == 1


@pytest.mark.parametrize(
    "db_error,redis_error,expected",
    [
        (OperationalError("SELECT 1", {}, OSError("db down")), None, {"postgres": "unavailable", "redis": "ok"}),
        (None, OSError("redis down"), {"postgres": "ok", "redis": "unavailable"}),
    ],
)
def test_readiness_returns_structured_503(db_error, redis_error, expected):
    with pytest.raises(HTTPException) as exc:
        readiness(request_for(FakeRedis(redis_error)), FakeDB(db_error))
    assert exc.value.status_code == 503
    assert exc.value.detail == {"status": "not_ready", "dependencies": expected}


def test_application_lifespan_closes_managed_redis_and_database(monkeypatch):
    redis_client = FakeRedis()
    redis_client.closed = False
    redis_client.close = lambda: setattr(redis_client, "closed", True)
    disposed = []
    monkeypatch.setattr(main_module, "create_redis_client", lambda: redis_client)
    monkeypatch.setattr(main_module, "engine", SimpleNamespace(dispose=lambda: disposed.append(True)))
    monkeypatch.setattr(main_module.settings, "require_safe_runtime_role", False)
    monkeypatch.setattr(main_module, "require_api_producer_authentication", lambda: None)
    app = FastAPI()

    async def run_lifespan():
        async with main_module.lifespan(app):
            assert app.state.redis_client is redis_client

    asyncio.run(run_lifespan())
    assert redis_client.closed
    assert disposed == [True]


def test_startup_uses_api_role_preflight(monkeypatch):
    calls = []
    monkeypatch.setattr(main_module, "require_api_producer_authentication", lambda: None)
    monkeypatch.setattr(
        main_module, "preflight_runtime_database",
        lambda *, expected_role: calls.append(expected_role),
    )
    redis_client = FakeRedis()
    redis_client.close = lambda: None
    monkeypatch.setattr(main_module, "create_redis_client", lambda: redis_client)

    async def run():
        async with main_module.lifespan(FastAPI()):
            pass

    asyncio.run(run())
    assert calls == ["sentinelx_api"]


def test_startup_refuses_to_initialize_services_when_role_preflight_fails(monkeypatch):
    from src.operators.access import UnsafeRuntimeDatabaseRole

    redis_created = []
    monkeypatch.setattr(main_module, "require_api_producer_authentication", lambda: None)

    def reject(*, expected_role):
        assert expected_role == "sentinelx_api"
        raise UnsafeRuntimeDatabaseRole("missing protected table")

    monkeypatch.setattr(main_module, "preflight_runtime_database", reject)
    monkeypatch.setattr(main_module, "create_redis_client", lambda: redis_created.append(True))

    async def run():
        async with main_module.lifespan(FastAPI()):
            raise AssertionError("startup unexpectedly yielded")

    with pytest.raises(UnsafeRuntimeDatabaseRole, match="missing protected table"):
        asyncio.run(run())
    assert redis_created == []
