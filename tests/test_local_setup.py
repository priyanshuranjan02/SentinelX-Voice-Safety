from scripts.check_local_setup import validate_local_setup


def _values():
    return {
        "DATABASE_URL": "postgresql+psycopg://sentinelx_runtime:secret@localhost:5432/sentinelx",
        "API_DATABASE_URL": "postgresql+psycopg://sentinelx_api:secret@localhost:5432/sentinelx",
        "MIGRATION_DATABASE_URL": "postgresql+psycopg://sentinelx_migrator:secret@localhost:5432/sentinelx",
        "OPERATOR_PROVISIONING_DATABASE_URL": "postgresql+psycopg://sentinelx_provisioner:secret@localhost:5432/sentinelx",
        "CREDENTIAL_ISSUER_DATABASE_URL": "postgresql+psycopg://sentinelx_credential_issuer:secret@localhost:5432/sentinelx",
        "POSTGRES_PASSWORD": "local-only-secret",
        "POSTGRES_ADMIN_DATABASE_URL": "postgresql+psycopg://sentinelx_admin:local-only-secret@localhost:5432/sentinelx",
        "POSTGRES_ADMIN_USER": "sentinelx_admin",
        "DATABASE_NAME": "sentinelx",
        "APP_ENV": "development",
        "REQUIRE_SAFE_RUNTIME_ROLE": "true",
        "PRODUCER_CREDENTIAL_PEPPER": "ab" * 32,
    }


def test_local_setup_accepts_distinct_role_urls_without_echoing_values():
    assert validate_local_setup(_values()) == []


def test_local_setup_rejects_missing_or_placeholder_roles_and_credentials():
    values = _values()
    values["DATABASE_URL"] = "postgresql+psycopg://sentinelx:replace-with-password@postgres/sentinelx"
    values["POSTGRES_PASSWORD"] = "replace-with-local-only-admin-password"
    problems = validate_local_setup(values)
    assert any("DATABASE_URL" in problem for problem in problems)
    assert any("POSTGRES_PASSWORD" in problem for problem in problems)


def test_local_setup_rejects_role_url_without_a_password():
    values = _values()
    values["DATABASE_URL"] = "postgresql+psycopg://sentinelx_runtime@postgres:5432/sentinelx"
    assert any("DATABASE_URL" in problem for problem in validate_local_setup(values))


def test_local_setup_requires_api_database_role_and_rejects_worker_role_for_api():
    values = _values()
    values.pop("API_DATABASE_URL")
    assert any("API_DATABASE_URL" in problem for problem in validate_local_setup(values))

    values = _values()
    values["API_DATABASE_URL"] = values["DATABASE_URL"]
    assert any("API_DATABASE_URL" in problem for problem in validate_local_setup(values))


def test_local_setup_requires_safe_runtime_check():
    values = _values()
    values["REQUIRE_SAFE_RUNTIME_ROLE"] = "false"
    assert any("REQUIRE_SAFE_RUNTIME_ROLE" in problem for problem in validate_local_setup(values))


def test_local_setup_rejects_remote_database_urls_and_nonlocal_environment():
    values = _values()
    values["DATABASE_URL"] = values["DATABASE_URL"].replace("localhost", "db.example.net")
    values["APP_ENV"] = "production"
    problems = validate_local_setup(values)
    assert any("DATABASE_URL" in problem for problem in problems)
    assert any("APP_ENV" in problem for problem in problems)


def test_local_setup_requires_credential_issuer_role_and_pepper():
    values = _values()
    values["CREDENTIAL_ISSUER_DATABASE_URL"] = values["DATABASE_URL"]
    values["PRODUCER_CREDENTIAL_PEPPER"] = "not-a-pepper"
    problems = validate_local_setup(values)
    assert any("CREDENTIAL_ISSUER_DATABASE_URL" in problem for problem in problems)
    assert any("PRODUCER_CREDENTIAL_PEPPER" in problem for problem in problems)


def test_policy_and_risk_admin_urls_are_validated_when_present_but_not_required_for_run():
    values = _values()
    assert validate_local_setup(values) == []

    values["POLICY_ADMIN_DATABASE_URL"] = (
        "postgresql+psycopg://sentinelx_runtime:secret@localhost:5432/sentinelx"
    )
    problems = validate_local_setup(values)
    assert any("POLICY_ADMIN_DATABASE_URL" in problem for problem in problems)
    assert "secret" not in " ".join(problems)

    values["POLICY_ADMIN_DATABASE_URL"] = (
        "postgresql+psycopg://sentinelx_policy_admin:secret@localhost:5432/sentinelx"
    )
    values["RISK_ADMIN_DATABASE_URL"] = (
        "postgresql+psycopg://sentinelx_risk_admin:secret@localhost:5432/sentinelx"
    )
    assert validate_local_setup(values) == []
