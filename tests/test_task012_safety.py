"""Task 012 safeguards reject non-local and non-test database targets."""

import json

import pytest

from scripts.task012 import failure_injection
from scripts.task012.safety import (
    Task012SafetyError,
    validate_task012_compose_config,
    validate_task012_database_targets,
    validate_task012_database_url,
    validate_task012_http_and_redis_urls,
    validate_task012_run_configuration,
)


def _database_urls(monkeypatch, *, host="localhost", port=55432, database="sentinelx_test"):
    monkeypatch.setenv("TASK012_DISPOSABLE_TARGET", "sentinelx_test")
    monkeypatch.setenv(
        "TASK012_DATABASE_URL",
        f"postgresql+psycopg://sentinelx_runtime:test-only@{host}:{port}/{database}",
    )
    monkeypatch.setenv(
        "TASK012_CREDENTIAL_ISSUER_DATABASE_URL",
        f"postgresql+psycopg://sentinelx_credential_issuer:test-only@{host}:{port}/{database}",
    )
    monkeypatch.setenv(
        "TASK012_API_DATABASE_URL",
        f"postgresql+psycopg://sentinelx_api:test-only@{host}:{port}/{database}",
    )
    monkeypatch.setenv(
        "TASK012_POLICY_ADMIN_DATABASE_URL",
        f"postgresql+psycopg://sentinelx_policy_admin:test-only@{host}:{port}/{database}",
    )


def _compose_config():
    services = {"postgres": {"environment": {"POSTGRES_DB": "sentinelx_test"}}}
    services["migrate"] = {"environment": {
        "MIGRATION_DATABASE_URL":
            "postgresql+psycopg://sentinelx_migrator:test-only@postgres:5432/sentinelx_test",
    }}
    for service in ("api", "outbox-publisher", "event-consumer", "finding-projector", "risk-projector"):
        services[service] = {"environment": {
            "DATABASE_URL": (
                "postgresql+psycopg://sentinelx_api:test-only@postgres:5432/sentinelx_test"
                if service == "api" else
                "postgresql+psycopg://sentinelx_runtime:test-only@postgres:5432/sentinelx_test"
            ),
        }}
    services["demo"] = {"environment": {
        "TASK012_API_URL": "http://api:8000",
        "TASK012_EXECUTION_CONTEXT": "compose",
        "TASK012_DATABASE_URL": "postgresql+psycopg://sentinelx_runtime:test-only@postgres:5432/sentinelx_test",
        "TASK012_CREDENTIAL_ISSUER_DATABASE_URL":
            "postgresql+psycopg://sentinelx_credential_issuer:test-only@postgres:5432/sentinelx_test",
        "TASK012_POLICY_ADMIN_DATABASE_URL":
            "postgresql+psycopg://sentinelx_policy_admin:test-only@postgres:5432/sentinelx_test",
        "TASK012_REDIS_URL": "redis://redis:6379/15",
    }}
    return {"services": services}


def test_task012_database_urls_require_acknowledged_local_test_target(monkeypatch):
    _database_urls(monkeypatch)
    validate_task012_database_targets()
    monkeypatch.delenv("TASK012_DISPOSABLE_TARGET")
    with pytest.raises(Task012SafetyError, match="TASK012_DISPOSABLE_TARGET"):
        validate_task012_database_targets()


@pytest.mark.parametrize(
    ("url", "role"),
    [
        ("postgresql://sentinelx_runtime@localhost/sentinelx", "sentinelx_runtime"),
        ("postgresql://sentinelx_provisioner@localhost/sentinelx_test", "sentinelx_runtime"),
        ("postgresql://sentinelx_runtime@remote.example/sentinelx_test", "sentinelx_runtime"),
        ("postgresql://sentinelx_runtime@localhost:0/sentinelx_test", "sentinelx_runtime"),
    ],
)
def test_task012_rejects_non_test_role_or_remote_database_without_echoing_url(url, role):
    with pytest.raises(Task012SafetyError) as error:
        validate_task012_database_url(url, name="TASK012_DATABASE_URL", role=role)
    assert "remote.example" not in str(error.value)
    assert "sentinelx_runtime@" not in str(error.value)


def test_task012_requires_role_urls_to_share_one_target(monkeypatch):
    _database_urls(monkeypatch)
    monkeypatch.setenv(
        "TASK012_POLICY_ADMIN_DATABASE_URL",
        "postgresql+psycopg://sentinelx_policy_admin:test-only@localhost:55433/sentinelx_test",
    )
    with pytest.raises(Task012SafetyError, match="same local test database"):
        validate_task012_database_targets()


def test_task012_host_mode_rejects_compose_only_database_hostname(monkeypatch):
    _database_urls(monkeypatch, host="postgres")
    with pytest.raises(Task012SafetyError, match="local PostgreSQL database"):
        validate_task012_database_targets()

    monkeypatch.setenv("TASK012_EXECUTION_CONTEXT", "compose")
    validate_task012_database_targets()


def test_task012_compose_aliases_are_accepted_only_in_compose_context():
    validate_task012_http_and_redis_urls(
        "http://api:8000", "redis://redis:6379/15", execution_context="compose"
    )
    with pytest.raises(Task012SafetyError):
        validate_task012_http_and_redis_urls(
            "http://api:8000", "redis://redis:6379/15", execution_context="host"
        )


def test_task012_host_loopback_endpoints_require_configured_ports(monkeypatch):
    monkeypatch.setenv("TASK012_API_PORT", "58123")
    monkeypatch.setenv("TASK012_REDIS_PORT", "56432")
    validate_task012_http_and_redis_urls(
        "http://127.0.0.1:58123", "redis://localhost:56432/15", execution_context="host"
    )

    for api_url, redis_url in (
        ("http://127.0.0.1:58000", "redis://localhost:56432/15"),
        ("http://127.0.0.1:58123", "redis://localhost:56379/15"),
        ("http://127.0.0.1:59999", "redis://localhost:59999/15"),
    ):
        with pytest.raises(Task012SafetyError):
            validate_task012_http_and_redis_urls(api_url, redis_url, execution_context="host")


@pytest.mark.parametrize("host", ["public.example", "192.0.2.10", "2001:db8::1"])
def test_task012_host_mode_rejects_non_loopback_api_or_redis_hosts(host):
    with pytest.raises(Task012SafetyError):
        validate_task012_http_and_redis_urls(
            f"http://{host}:58000" if ":" not in host else f"http://[{host}]:58000",
            "redis://localhost:56379/15",
            execution_context="host",
        )
    with pytest.raises(Task012SafetyError):
        validate_task012_http_and_redis_urls(
            "http://localhost:58000",
            f"redis://{host}:56379/15" if ":" not in host else f"redis://[{host}]:56379/15",
            execution_context="host",
        )


def test_task012_existing_safe_host_and_compose_endpoint_sets_remain_valid():
    validate_task012_http_and_redis_urls(
        "http://127.0.0.1:58000", "redis://localhost:56379/15", execution_context="host"
    )
    validate_task012_http_and_redis_urls(
        "http://api:8000", "redis://redis:6379/15", execution_context="compose"
    )


def test_task012_endpoint_urls_reject_ambiguous_components():
    with pytest.raises(Task012SafetyError, match="TASK012_EXECUTION_CONTEXT"):
        validate_task012_http_and_redis_urls(
            "http://127.0.0.1:58000", "redis://localhost:56379/15", execution_context="unknown"
        )
    for api_url, redis_url in (
        ("http://user@localhost:58000", "redis://localhost:56379/15"),
        ("http://localhost:58000/path", "redis://localhost:56379/15"),
        ("http://localhost:58000", "redis://localhost:56379/15?query=1"),
        ("https://localhost:58000", "redis://localhost:56379/15"),
        ("http://localhost", "redis://localhost:56379/15"),
    ):
        with pytest.raises(Task012SafetyError):
            validate_task012_http_and_redis_urls(api_url, redis_url, execution_context="host")


def test_task012_requires_local_api_and_redis_db_15():
    validate_task012_http_and_redis_urls(
        "http://127.0.0.1:58000", "redis://localhost:56379/15", execution_context="host"
    )
    with pytest.raises(Task012SafetyError):
        validate_task012_http_and_redis_urls(
            "https://public.example", "redis://localhost:56379/15", execution_context="host"
        )
    with pytest.raises(Task012SafetyError):
        validate_task012_http_and_redis_urls(
            "http://localhost:58000", "redis://redis:6379/0", execution_context="host"
        )


def test_task012_compose_safety_accepts_actual_migration_database_url_key():
    validate_task012_compose_config(_compose_config())
    config = _compose_config()
    config["services"]["migrate"]["environment"]["MIGRATION_DATABASE_URL"] = (
        "postgresql+psycopg://sentinelx_migrator:test-only@postgres:5432/sentinelx"
    )
    with pytest.raises(Task012SafetyError, match="MIGRATION_DATABASE_URL"):
        validate_task012_compose_config(config)


def test_task012_compose_requires_api_role_and_runtime_role_separately():
    config = _compose_config()
    config["services"]["api"]["environment"]["DATABASE_URL"] = (
        "postgresql+psycopg://sentinelx_runtime:test-only@postgres:5432/sentinelx_test"
    )
    with pytest.raises(Task012SafetyError, match="api.DATABASE_URL"):
        validate_task012_compose_config(config)


def test_task012_compose_safety_rejects_admin_urls_on_workers():
    config = _compose_config()
    config["services"]["risk-projector"]["environment"]["TASK012_POLICY_ADMIN_DATABASE_URL"] = (
        "postgresql+psycopg://sentinelx_policy_admin:placeholder@postgres:5432/sentinelx_test"
    )
    with pytest.raises(Task012SafetyError, match="privileged database configuration"):
        validate_task012_compose_config(config)


def test_failure_preflight_reads_real_compose_migration_configuration(monkeypatch):
    _database_urls(monkeypatch)
    monkeypatch.setenv("TASK012_API_URL", "http://127.0.0.1:58000")
    monkeypatch.setenv("TASK012_REDIS_URL", "redis://localhost:56379/15")
    monkeypatch.setenv("TASK012_EXECUTION_CONTEXT", "host")
    monkeypatch.setattr(failure_injection, "PROJECT", "sentinelx-task012-test")
    monkeypatch.setattr(
        failure_injection,
        "compose",
        lambda *args: json.dumps(_compose_config()) if args == ("config", "--format", "json") else "",
    )
    failure_injection.preflight()


def test_task012_run_configuration_rejects_non_disposable_database_before_use(monkeypatch):
    _database_urls(monkeypatch, database="sentinelx")
    with pytest.raises(Task012SafetyError, match="sentinelx_test"):
        validate_task012_run_configuration("http://localhost:58000", "redis://localhost:56379/15")
