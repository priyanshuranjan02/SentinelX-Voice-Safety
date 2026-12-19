"""Validate local Compose role configuration without displaying credentials."""

from __future__ import annotations

from pathlib import Path
import re
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "DATABASE_URL": "sentinelx_runtime",
    "API_DATABASE_URL": "sentinelx_api",
    "MIGRATION_DATABASE_URL": "sentinelx_migrator",
    "OPERATOR_PROVISIONING_DATABASE_URL": "sentinelx_provisioner",
    "CREDENTIAL_ISSUER_DATABASE_URL": "sentinelx_credential_issuer",
}
OPTIONAL_ADMIN_ROLES = {
    "POLICY_ADMIN_DATABASE_URL": "sentinelx_policy_admin",
    "RISK_ADMIN_DATABASE_URL": "sentinelx_risk_admin",
}
PLACEHOLDERS = ("replace-with-", "example", "changeme", "placeholder")
LOCAL_HOSTS = {"postgres", "localhost", "127.0.0.1", "::1"}


def _local_env() -> dict[str, str]:
    path = ROOT / ".env"
    if not path.is_file():
        raise ValueError(".env is missing; run `cp .env.example .env` and complete local setup")
    values: dict[str, str] = {}
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip().strip("\"'")
    return values


def validate_local_setup(values: dict[str, str]) -> list[str]:
    problems: list[str] = []
    database_name = values.get("DATABASE_NAME", "sentinelx")

    def validate_role_url(name: str, expected_user: str, *, required: bool) -> None:
        value = values.get(name, "")
        if not value and not required:
            return
        try:
            parsed = urlsplit(value)
            if (
                parsed.scheme not in {"postgres", "postgresql", "postgresql+psycopg"}
                or parsed.username != expected_user
                or not parsed.hostname
                or not parsed.path.strip("/")
                or not parsed.password
                or any(marker in parsed.password.lower() for marker in PLACEHOLDERS)
                or parsed.hostname not in LOCAL_HOSTS
                or parsed.path.strip("/") != database_name
                or any(marker in value.lower() for marker in PLACEHOLDERS)
            ):
                raise ValueError
        except ValueError:
            problems.append(f"{name} must be a completed local PostgreSQL URL for role {expected_user}")

    for name, expected_user in REQUIRED.items():
        validate_role_url(name, expected_user, required=True)
    for name, expected_user in OPTIONAL_ADMIN_ROLES.items():
        validate_role_url(name, expected_user, required=False)
    password = values.get("POSTGRES_PASSWORD", "")
    if not password or any(marker in password.lower() for marker in PLACEHOLDERS):
        problems.append("POSTGRES_PASSWORD must be set to a local-only secret")
    pepper = values.get("PRODUCER_CREDENTIAL_PEPPER", "")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", pepper):
        problems.append("PRODUCER_CREDENTIAL_PEPPER must be a configured 256-bit hexadecimal value")
    admin_url = values.get("POSTGRES_ADMIN_DATABASE_URL", "")
    try:
        parsed_admin = urlsplit(admin_url)
        if (
            parsed_admin.scheme not in {"postgres", "postgresql", "postgresql+psycopg"}
            or parsed_admin.username != values.get("POSTGRES_ADMIN_USER", "sentinelx_admin")
            or parsed_admin.path.strip("/") != values.get("DATABASE_NAME", "sentinelx")
            or parsed_admin.password != password
            or not parsed_admin.hostname
            or parsed_admin.hostname not in LOCAL_HOSTS
            or any(marker in admin_url.lower() for marker in PLACEHOLDERS)
        ):
            raise ValueError
    except ValueError:
        problems.append("POSTGRES_ADMIN_DATABASE_URL must be a completed local admin URL for DATABASE_NAME")
    if values.get("REQUIRE_SAFE_RUNTIME_ROLE", "true").lower() != "true":
        problems.append("local Compose run requires REQUIRE_SAFE_RUNTIME_ROLE=true")
    if values.get("APP_ENV", "development").strip().lower() not in {"development", "dev"}:
        problems.append("make run is restricted to APP_ENV=development")
    return problems


def main() -> int:
    try:
        problems = validate_local_setup(_local_env())
    except ValueError as exc:
        problems = [str(exc)]
    if problems:
        print("SentinelX local setup is incomplete:")
        for problem in problems:
            print(f"- {problem}")
        print("See docs/database-role-provisioning.md; credential values were not displayed.")
        return 2
    print("Local role URLs are configured. Compose startup will verify API/worker roles and ownership.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
