"""Compose topology assertions; mocked/static configuration tests."""

from pathlib import Path

import yaml

from src.core.config import settings


def test_migrations_gate_api_publisher_and_consumer_startup():
    compose = yaml.safe_load(Path("docker-compose.yml").read_text())
    services = compose["services"]
    assert services["migrate"]["depends_on"]["postgres"]["condition"] == "service_healthy"
    for name in ("api", "outbox-publisher", "event-consumer"):
        assert services[name]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert services["outbox-publisher"]["stop_grace_period"] == "20s"
    grace_seconds = int(services["outbox-publisher"]["stop_grace_period"].removesuffix("s"))
    assert grace_seconds >= settings.outbox_shutdown_timeout_seconds
    assert services["event-consumer"]["stop_grace_period"] == "20s"
    consumer_grace_seconds = int(services["event-consumer"]["stop_grace_period"].removesuffix("s"))
    assert consumer_grace_seconds >= settings.consumer_shutdown_timeout_seconds
    assert "postgres_data:/var/lib/postgresql/data" in services["postgres"]["volumes"]
    assert "redis_data:/data" in services["redis"]["volumes"]


def test_task012_override_routes_all_workers_and_healthcheck_to_disposable_database():
    class ComposeLoader(yaml.SafeLoader):
        pass

    ComposeLoader.add_constructor(
        "!override", lambda loader, node: loader.construct_sequence(node)
    )
    override = yaml.load(
        Path("scripts/task012/compose.override.yml").read_text(), Loader=ComposeLoader
    )
    services = override["services"]
    expected = "postgresql+psycopg://sentinelx:sentinelx@postgres:5432/sentinelx_test"
    for name in ("migrate", "api", "outbox-publisher", "event-consumer", "finding-projector", "risk-projector"):
        assert services[name]["environment"]["DATABASE_URL"] == expected
    assert services["postgres"]["environment"]["POSTGRES_DB"] == "sentinelx_test"
    assert "sentinelx_test" in " ".join(services["postgres"]["healthcheck"]["test"])
    assert services["risk-projector"]["environment"]["REDIS_URL"] == "redis://redis:6379/15"
