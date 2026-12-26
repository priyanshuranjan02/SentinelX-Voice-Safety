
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
    assert services["migrate"]["environment"].keys() == {
        "APP_ENV", "PRODUCER_CREDENTIAL_AUTHENTICATION_ENABLED", "MIGRATION_DATABASE_URL",
    }
    assert "${APP_ENV:?" in services["api"]["environment"]["APP_ENV"]
    assert services["postgres"]["ports"] == ["127.0.0.1:${POSTGRES_HOST_PORT:-5432}:5432"]
    assert services["redis"]["ports"] == ["127.0.0.1:${REDIS_HOST_PORT:-6379}:6379"]
    assert services["api"]["ports"] == ["127.0.0.1:${API_HOST_PORT:-8000}:8000"]
    assert "${POSTGRES_PASSWORD:?" in services["postgres"]["environment"]["POSTGRES_PASSWORD"]
    assert "DATABASE_URL" in services["api"]["environment"]
    assert services["api"]["environment"]["DATABASE_URL"] == (
        "${API_DATABASE_URL:?Set API_DATABASE_URL to the non-owner sentinelx_api role URL}"
    )
    assert services["outbox-publisher"]["environment"]["DATABASE_URL"] == "${DATABASE_URL:?Set DATABASE_URL to the non-owner runtime role URL}"
    assert services["api"]["environment"]["PRODUCER_CREDENTIAL_AUTHENTICATION_ENABLED"] == "true"
    assert "PRODUCER_CREDENTIAL_PEPPER" in services["api"]["environment"]
    assert services["api"]["environment"]["OPERATOR_AUTH_ENABLED"] == "${OPERATOR_AUTH_ENABLED:-false}"
    assert "WORKOS_API_KEY" in services["api"]["environment"]
    for name in ("api", "outbox-publisher", "event-consumer", "finding-projector", "risk-projector"):
        assert "MIGRATION_DATABASE_URL" not in services[name]["environment"]
        assert "API_DATABASE_URL" not in services[name]["environment"]
        assert "OPERATOR_PROVISIONING_DATABASE_URL" not in services[name]["environment"]
        assert "env_file" not in services[name]
    for name in ("outbox-publisher", "event-consumer", "finding-projector", "risk-projector"):
        assert services[name]["environment"]["PRODUCER_CREDENTIAL_AUTHENTICATION_ENABLED"] == "false"
        assert "PRODUCER_CREDENTIAL_PEPPER" not in services[name]["environment"]
        assert "POLICY_ADMIN_DATABASE_URL" not in services[name]["environment"]
        assert "RISK_ADMIN_DATABASE_URL" not in services[name]["environment"]
        assert "WORKOS_API_KEY" not in services[name]["environment"]
        assert "WORKOS_PREVIOUS_COOKIE_PASSWORD" not in services[name]["environment"]
        assert "CREDENTIAL_ISSUER_DATABASE_URL" not in services[name]["environment"]
        assert "sentinelx_credential_issuer" not in str(services[name]["environment"])
    for name in ("finding-projector", "risk-projector"):
        for variable in (
            "RISK_MODEL_SCOPE",
            "RISK_MODEL_SCOPE_ID",
            "RISK_MODEL_ID",
            "RISK_MODEL_VERSION",
        ):
            assert variable in services[name]["environment"]
    assert "CREDENTIAL_ISSUER_DATABASE_URL" not in services["api"]["environment"]
    assert "POLICY_ADMIN_DATABASE_URL" not in services["api"]["environment"]
    assert "RISK_ADMIN_DATABASE_URL" not in services["api"]["environment"]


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
    assert services["migrate"]["environment"]["MIGRATION_DATABASE_URL"] == (
        "${TASK012_MIGRATION_DATABASE_URL:?Set the generated disposable migrator URL}"
    )
    expected_api = "${TASK012_API_DATABASE_URL:?Set the generated disposable API URL}"
    expected_runtime = "${TASK012_RUNTIME_DATABASE_URL:?Set the generated disposable runtime URL}"
    assert services["api"]["environment"]["DATABASE_URL"] == expected_api
    for name in ("outbox-publisher", "event-consumer", "finding-projector", "risk-projector"):
        assert services[name]["environment"]["DATABASE_URL"] == expected_runtime
        assert "TASK012_API_DATABASE_URL" not in services[name]["environment"]
    assert services["api"]["environment"]["REQUIRE_SAFE_RUNTIME_ROLE"] == "true"
    assert services["outbox-publisher"]["environment"]["REQUIRE_SAFE_RUNTIME_ROLE"] == "true"
    assert services["postgres"]["environment"]["POSTGRES_DB"] == "sentinelx_test"
    assert "sentinelx_test" in " ".join(services["postgres"]["healthcheck"]["test"])
    assert services["risk-projector"]["environment"]["REDIS_URL"] == "redis://redis:6379/15"
    for name in ("outbox-publisher", "event-consumer", "finding-projector", "risk-projector"):
        assert services[name]["environment"]["PRODUCER_CREDENTIAL_AUTHENTICATION_ENABLED"] == "false"
        assert "PRODUCER_CREDENTIAL_PEPPER" not in services[name]["environment"]
        assert "POLICY_ADMIN_DATABASE_URL" not in services[name]["environment"]
        assert "RISK_ADMIN_DATABASE_URL" not in services[name]["environment"]
    assert services["demo"]["environment"]["TASK012_API_DATABASE_URL"] == expected_api
    assert "TASK012_POLICY_ADMIN_DATABASE_URL" in services["demo"]["environment"]
    assert "TASK012_CREDENTIAL_ISSUER_DATABASE_URL" in services["demo"]["environment"]
    assert services["demo"]["environment"]["TASK012_EXECUTION_CONTEXT"] == "compose"
    assert services["demo"]["environment"]["TASK012_DISPOSABLE_TARGET"] == (
        "${TASK012_DISPOSABLE_TARGET:?Set TASK012_DISPOSABLE_TARGET=sentinelx_test after verifying the disposable project}"
    )
    assert "./scripts:/sentinelx/scripts:ro" in services["postgres"]["volumes"]
    assert services["api"]["ports"] == ["127.0.0.1:${TASK012_API_PORT:-58000}:8000"]
    assert services["api"]["environment"]["EVENT_INGEST_IP_REQUESTS_PER_MINUTE"] == "100000"
    assert services["api"]["environment"]["EVENT_INGEST_CREDENTIAL_REQUESTS_PER_MINUTE"] == "100000"

def test_local_redis_inputs_are_service_specific():
    services = yaml.safe_load(Path("docker-compose.yml").read_text())["services"]
    for service, prefix in (("api", "API"), ("outbox-publisher", "PUBLISHER"), ("event-consumer", "CONSUMER")):
        assert services[service]["environment"]["REDIS_URL"] == (
            "${" + prefix + "_REDIS_URL:-redis://redis:6379/0}"
        )
    for service in ("migrate", "finding-projector", "risk-projector"):
        assert "REDIS_URL" not in services[service]["environment"]
