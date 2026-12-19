"""Fail-closed target checks for standalone Task 012 tools.

These checks constrain Task 012 to the explicitly acknowledged local test
database. They are operational safeguards, not proof that a local Docker volume
is ephemeral; operators must still verify the Compose project and resource IDs.
"""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url


TEST_DATABASE = "sentinelx_test"
ALLOWED_DATABASE_HOSTS = {"localhost", "127.0.0.1", "::1"}
COMPOSE_DATABASE_HOSTS = ALLOWED_DATABASE_HOSTS | {"postgres"}
TASK012_SERVICE_PORTS = {"api": 8000, "redis": 6379}


class Task012SafetyError(ValueError):
    """A Task 012 target is missing or outside the local disposable boundary."""


def require_disposable_acknowledgement() -> None:
    if os.getenv("TASK012_DISPOSABLE_TARGET") != TEST_DATABASE:
        raise Task012SafetyError(
            "set TASK012_DISPOSABLE_TARGET=sentinelx_test only after verifying the disposable target"
        )


def _execution_context() -> str:
    context = os.getenv("TASK012_EXECUTION_CONTEXT", "host")
    if context not in {"host", "compose"}:
        raise Task012SafetyError("TASK012_EXECUTION_CONTEXT must be host or compose")
    return context


def _configured_host_port(variable: str, default: int) -> int:
    try:
        port = int(os.getenv(variable, str(default)))
    except ValueError:
        raise Task012SafetyError(f"{variable} must be a valid port") from None
    if not 1 <= port <= 65535:
        raise Task012SafetyError(f"{variable} must be between 1 and 65535")
    return port


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_task012_database_url(
    value: str | None, *, name: str, role: str, allow_compose_service_host: bool = False,
) -> tuple[str, str, int]:
    """Validate one URL without ever including its value in an error message."""
    if not value:
        raise Task012SafetyError(f"{name} is required for the disposable Task 012 target")
    try:
        url = make_url(value)
        port = url.port if url.port is not None else 5432
    except (TypeError, ValueError):
        raise Task012SafetyError(f"{name} must target local PostgreSQL database {TEST_DATABASE}") from None
    if (
        not url.drivername.startswith("postgresql")
        or url.username != role
        or url.database != TEST_DATABASE
        or (url.host or "").lower() not in (
            COMPOSE_DATABASE_HOSTS if allow_compose_service_host else ALLOWED_DATABASE_HOSTS
        )
        or not 1 <= port <= 65535
    ):
        raise Task012SafetyError(
            f"{name} must use role {role} on local PostgreSQL database {TEST_DATABASE}"
        )
    return ((url.host or "").lower(), url.database, port)


def validate_task012_database_targets(*, include_migration: bool = False) -> None:
    """Check task-scoped URLs share one local test target and expected roles."""
    require_disposable_acknowledgement()
    execution_context = _execution_context()
    allow_compose_service_host = execution_context == "compose"
    values = [
        ("TASK012_DATABASE_URL", os.getenv("TASK012_DATABASE_URL"), "sentinelx_runtime"),
        ("TASK012_API_DATABASE_URL", os.getenv("TASK012_API_DATABASE_URL"), "sentinelx_api"),
        ("TASK012_CREDENTIAL_ISSUER_DATABASE_URL",
         os.getenv("TASK012_CREDENTIAL_ISSUER_DATABASE_URL"), "sentinelx_credential_issuer"),
        ("TASK012_POLICY_ADMIN_DATABASE_URL",
         os.getenv("TASK012_POLICY_ADMIN_DATABASE_URL"), "sentinelx_policy_admin"),
    ]
    if include_migration:
        values.append(("TASK012_MIGRATION_DATABASE_URL",
                       os.getenv("TASK012_MIGRATION_DATABASE_URL"), "sentinelx_migrator"))
    targets = {
        name: validate_task012_database_url(
            value, name=name, role=role,
            allow_compose_service_host=allow_compose_service_host,
        )
        for name, value, role in values
    }
    if len(set(targets.values())) != 1:
        raise Task012SafetyError("all Task 012 database URLs must target the same local test database")


def validate_task012_http_and_redis_urls(
    api_url: str,
    redis_url: str,
    *,
    execution_context: str | None = None,
) -> None:
    """Allow only Task 012's configured loopback or internal Compose endpoints."""
    context = _execution_context() if execution_context is None else execution_context
    if context not in {"host", "compose"}:
        raise Task012SafetyError("TASK012_EXECUTION_CONTEXT must be host or compose")
    try:
        api = urlsplit(api_url)
        api_port = api.port
        redis = urlsplit(redis_url)
        redis_port = redis.port
    except ValueError:
        raise Task012SafetyError("Task 012 API and Redis endpoints must be local") from None
    api_host = (api.hostname or "").lower()
    redis_host = (redis.hostname or "").lower()
    if context == "host":
        api_host_ok = _is_loopback_host(api_host)
        redis_host_ok = _is_loopback_host(redis_host)
        api_port_ok = api_port == _configured_host_port("TASK012_API_PORT", 58000)
        redis_port_ok = redis_port == _configured_host_port("TASK012_REDIS_PORT", 56379)
    else:
        api_host_ok = api_host == "api"
        redis_host_ok = redis_host == "redis"
        api_port_ok = api_port == TASK012_SERVICE_PORTS["api"]
        redis_port_ok = redis_port == TASK012_SERVICE_PORTS["redis"]
    if (
        api.scheme != "http"
        or not api.netloc
        or api.username is not None
        or api.password is not None
        or api.path
        or api.query
        or api.fragment
        or not api_host_ok
        or api_port is None
        or not api_port_ok
        or redis.scheme != "redis"
        or not redis.netloc
        or redis.username is not None
        or redis.password is not None
        or redis.query
        or redis.fragment
        or not redis_host_ok
        or redis_port is None
        or not redis_port_ok
        or redis.path != "/15"
    ):
        raise Task012SafetyError(
            "Task 012 API and Redis endpoints must match the selected local or Compose targets; Redis must use DB 15"
        )


def validate_task012_run_configuration(api_url: str, redis_url: str) -> None:
    require_disposable_acknowledgement()
    validate_task012_database_targets()
    validate_task012_http_and_redis_urls(api_url, redis_url)


def validate_task012_compose_config(config: dict) -> None:
    """Check merged Compose database endpoints before failure injection stops services."""
    services = config.get("services", {})
    postgres_db = services.get("postgres", {}).get("environment", {}).get("POSTGRES_DB")
    if postgres_db != TEST_DATABASE:
        raise Task012SafetyError(f"Task 012 Compose PostgreSQL must use {TEST_DATABASE}")

    expected = {
        ("migrate", "MIGRATION_DATABASE_URL"): "sentinelx_migrator",
        ("api", "DATABASE_URL"): "sentinelx_api",
        ("outbox-publisher", "DATABASE_URL"): "sentinelx_runtime",
        ("event-consumer", "DATABASE_URL"): "sentinelx_runtime",
        ("finding-projector", "DATABASE_URL"): "sentinelx_runtime",
        ("risk-projector", "DATABASE_URL"): "sentinelx_runtime",
        ("demo", "TASK012_DATABASE_URL"): "sentinelx_runtime",
        ("demo", "TASK012_CREDENTIAL_ISSUER_DATABASE_URL"): "sentinelx_credential_issuer",
        ("demo", "TASK012_POLICY_ADMIN_DATABASE_URL"): "sentinelx_policy_admin",
    }
    targets: dict[str, tuple[str, str, int]] = {}
    for (service_name, variable), role in expected.items():
        environment = services.get(service_name, {}).get("environment", {})
        targets[f"{service_name}.{variable}"] = validate_task012_database_url(
            environment.get(variable), name=f"{service_name}.{variable}", role=role,
            allow_compose_service_host=True,
        )
    if len(set(targets.values())) != 1:
        raise Task012SafetyError("Task 012 Compose database URLs do not identify one local test database")
    if services.get("demo", {}).get("environment", {}).get("TASK012_EXECUTION_CONTEXT") != "compose":
        raise Task012SafetyError("Task 012 demo service must declare its Compose execution context")
    demo_environment = services.get("demo", {}).get("environment", {})
    validate_task012_http_and_redis_urls(
        demo_environment.get("TASK012_API_URL", ""),
        demo_environment.get("TASK012_REDIS_URL", ""),
        execution_context="compose",
    )

    privileged_variables = {
        "MIGRATION_DATABASE_URL", "CREDENTIAL_ISSUER_DATABASE_URL",
        "POLICY_ADMIN_DATABASE_URL", "RISK_ADMIN_DATABASE_URL",
        "API_DATABASE_URL", "TASK012_API_DATABASE_URL",
        "TASK012_CREDENTIAL_ISSUER_DATABASE_URL", "TASK012_POLICY_ADMIN_DATABASE_URL",
    }
    ordinary_services = {"api", "outbox-publisher", "event-consumer", "finding-projector", "risk-projector"}
    for service_name in ordinary_services:
        environment = services.get(service_name, {}).get("environment", {})
        leaked = privileged_variables.intersection(environment)
        if leaked:
            raise Task012SafetyError(
                f"privileged database configuration must not be passed to {service_name}"
            )
    worker_services = ordinary_services - {"api"}
    for service_name in worker_services:
        environment = services.get(service_name, {}).get("environment", {})
        if {"PRODUCER_CREDENTIAL_PEPPER", "TASK012_CREDENTIAL_PEPPER"}.intersection(environment):
            raise Task012SafetyError(f"producer credential pepper must not be passed to {service_name}")
    for service_name, environment in (
        (name, service.get("environment", {}))
        for name, service in services.items() if name != "migrate"
    ):
        if "MIGRATION_DATABASE_URL" in environment:
            raise Task012SafetyError("migration database configuration is limited to the migrate service")
