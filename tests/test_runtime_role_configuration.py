import pytest

from src.core.config import Settings


def valid_operator_auth_values():
    return dict(
        operator_auth_enabled=True,
        workos_api_key="server-only-test-key",
        workos_client_id="client_test_123",
        workos_redirect_uri="https://sentinelx.example/api/v1/operator/auth/callback",
        workos_cookie_password="x" * 32,
        operator_auth_issuer="https://api.workos.com/user_management/client_test_123",
        operator_auth_jwks_url="https://api.workos.com/user_management/client_test_123/.well-known/jwks.json",
        operator_auth_audience="sentinelx-control-center",
        public_base_url="https://sentinelx.example",
        operator_frontend_url="https://console.sentinelx.example",
        allowed_origins="https://console.sentinelx.example",
    )


def test_safe_runtime_preflight_defaults_on_in_local_development():
    settings = Settings(app_env="development")
    assert settings.require_safe_runtime_role is True


def test_fact_ingestion_rate_limit_defaults_and_requires_positive_values():
    settings = Settings()
    assert settings.fact_ingest_ip_requests_per_minute == 300
    assert settings.fact_ingest_credential_requests_per_minute == 120
    with pytest.raises(ValueError):
        Settings(fact_ingest_ip_requests_per_minute=0)
    with pytest.raises(ValueError):
        Settings(fact_ingest_credential_requests_per_minute=0)


def test_local_development_can_explicitly_opt_out_for_disposable_workflows():
    settings = Settings(
        app_env="development",
        require_safe_runtime_role=False,
        allow_unsafe_runtime_role_for_local_development=True,
    )
    assert settings.require_safe_runtime_role is False


@pytest.mark.parametrize("environment", ["staging", "production"])
def test_nonlocal_environment_cannot_disable_runtime_preflight(environment):
    values = {"app_env": environment, "require_safe_runtime_role": False}
    if environment == "production":
        values["producer_credential_pepper"] = "ab" * 32
    with pytest.raises(ValueError, match="only in local development"):
        Settings(**values)


def test_nonlocal_explicit_local_bypass_flag_is_still_rejected():
    with pytest.raises(ValueError, match="only in local development"):
        Settings(
            app_env="staging",
            require_safe_runtime_role=False,
            allow_unsafe_runtime_role_for_local_development=True,
        )


def test_operator_auth_enablement_requires_complete_server_configuration():
    with pytest.raises(ValueError, match="OPERATOR_AUTH_ENABLED requires"):
        Settings(operator_auth_enabled=True)


def test_production_operator_auth_fails_closed_until_mfa_assurance_contract_exists():
    values = valid_operator_auth_values()
    values.update(app_env="production", producer_credential_pepper="ab" * 32)
    with pytest.raises(ValueError, match="verified MFA assurance contract"):
        Settings(**values)


def test_production_api_startup_rejects_disabled_operator_auth(monkeypatch):
    from src.core.config import settings
    from src.main import require_production_operator_authentication

    monkeypatch.setattr(settings, "app_env", "prod")
    monkeypatch.setattr(settings, "operator_auth_enabled", False)
    with pytest.raises(RuntimeError, match="OPERATOR_AUTH_ENABLED=true"):
        require_production_operator_authentication()


def test_production_accepts_https_allowed_origins():
    settings = Settings(
        app_env="production",
        redis_url="rediss://test-user:synthetic@cache.example.org/0",
        producer_credential_pepper="ab" * 32,
        allowed_origins="https://console.sentinelx.example",
    )

    assert settings.allowed_origin_list == ["https://console.sentinelx.example"]


@pytest.mark.parametrize("environment", ["production", "prod"])
def test_production_aliases_reject_http_allowed_origins(environment):
    values = {"app_env": environment, "allowed_origins": "http://console.sentinelx.example"}
    values["producer_credential_pepper"] = "ab" * 32

    with pytest.raises(ValueError, match="ALLOWED_ORIGINS entries must use HTTPS in production"):
        Settings(**values)


def test_development_continues_accepting_http_allowed_origins():
    settings = Settings(app_env="development", allowed_origins="http://localhost:5173")

    assert settings.allowed_origin_list == ["http://localhost:5173"]


def test_worker_settings_do_not_require_producer_pepper_in_production():
    worker_settings = Settings(
        app_env="production",
        producer_credential_authentication_enabled=False,
        _env_file=None,
    )
    assert worker_settings.producer_credential_pepper is None
    assert worker_settings.producer_credential_authentication_enabled is False


@pytest.mark.parametrize("port", ["abc", "99999", "0"])
def test_allowed_origins_reject_invalid_ports(port):
    with pytest.raises(ValueError, match="valid hostname and port|between 1 and 65535"):
        Settings(allowed_origins=f"http://localhost:{port}")


def test_allowed_origins_accept_valid_ports_and_preserve_canonical_strings():
    configured = "https://localhost:8443,http://localhost:5173"

    settings = Settings(app_env="development", allowed_origins=configured)

    assert settings.allowed_origin_list == ["https://localhost:8443", "http://localhost:5173"]


@pytest.mark.parametrize("origin", ["http://localhost:80", "https://localhost:443"])
def test_allowed_origins_reject_explicit_default_ports(origin):
    with pytest.raises(ValueError, match="canonical origin serialization"):
        Settings(app_env="development", allowed_origins=origin)


@pytest.mark.parametrize(
    "origin",
    [
        "HTTP://localhost",
        "http://LOCALHOST",
        "https://bücher.example",
        "http://[0:0:0:0:0:0:0:1]:5173",
    ],
)
def test_allowed_origins_reject_noncanonical_scheme_host_and_ip_serialization(origin):
    with pytest.raises(ValueError, match="canonical origin serialization"):
        Settings(app_env="development", allowed_origins=origin)


def test_allowed_origins_accepts_ascii_idna_and_canonical_bracketed_ipv6():
    configured = "https://xn--bcher-kva.example,http://[::1]:5173"

    settings = Settings(app_env="development", allowed_origins=configured)

    assert settings.allowed_origin_list == ["https://xn--bcher-kva.example", "http://[::1]:5173"]


@pytest.mark.parametrize(
    "origins",
    [
        "http://localhost,http://localhost",
        "https://console.sentinelx.example,https://console.sentinelx.example",
    ],
)
def test_allowed_origins_reject_duplicate_equivalent_origins(origins):
    with pytest.raises(ValueError, match="duplicate equivalent origins"):
        Settings(allowed_origins=origins)


@pytest.mark.parametrize(
    "origin",
    [
        "http://",
        "http://bad_host.example",
        "http://-bad.example",
        "http://example..com",
        "http://999.999.999.999",
    ],
)
def test_allowed_origins_reject_missing_or_malformed_hostnames(origin):
    with pytest.raises(ValueError, match="valid hostname"):
        Settings(allowed_origins=origin)


@pytest.mark.parametrize("audience", [None, "", "   "])
def test_operator_auth_rejects_missing_or_blank_audience(audience):
    values = valid_operator_auth_values()
    values["operator_auth_audience"] = audience
    with pytest.raises(ValueError, match="OPERATOR_AUTH_AUDIENCE"):
        Settings(**values)


def test_operator_auth_requires_exact_callback_origin_and_cookie_key():
    values = valid_operator_auth_values()
    assert Settings(**values).operator_auth_enabled is True
    with pytest.raises(ValueError, match="WORKOS_REDIRECT_URI must exactly match"):
        Settings(**{**values, "workos_redirect_uri": "https://attacker.example/callback"})


def test_operator_auth_rejects_http_jwks_issuer_and_nonpositive_session_ttl():
    values = valid_operator_auth_values()
    with pytest.raises(ValueError, match="OPERATOR_AUTH_JWKS_URL must be an exact HTTPS URL"):
        Settings(**{**values, "operator_auth_jwks_url": "http://attacker.example/jwks"})
    with pytest.raises(ValueError):
        Settings(**{**values, "operator_session_idle_ttl_seconds": 0})


@pytest.mark.parametrize("field,value", [
    ("workos_api_key", "   "),
    ("workos_cookie_password", " " * 32),
    ("operator_auth_allowed_algorithms", ""),
    ("operator_auth_allowed_algorithms", "RS256,HS256"),
])
def test_operator_configuration_fails_before_login(field, value):
    with pytest.raises(ValueError, match=field.upper()):
        Settings(**{**valid_operator_auth_values(), field: value})


@pytest.mark.parametrize("env", [None, "", " ", "prodution", "stage", "local", "development2"])
def test_environment_must_be_explicit_and_recognized(monkeypatch, env):
    monkeypatch.delenv("APP_ENV", raising=False)
    with pytest.raises(ValueError, match="(?i)app_env"):
        Settings(_env_file=None, **({} if env is None else {"app_env": env}))


@pytest.mark.parametrize("field", ["public_base_url", "operator_frontend_url", "allowed_origins"])
def test_staging_auth_requires_https(field):
    values = valid_operator_auth_values()
    values[field] = values[field].replace("https:", "http:")
    with pytest.raises(ValueError, match="HTTPS"):
        Settings(app_env=" STAGING ", **values)


def test_staging_api_requires_public_https_even_without_login(monkeypatch):
    from src.main import require_production_operator_authentication, settings

    monkeypatch.setattr(settings, "app_env", "staging")
    monkeypatch.setattr(settings, "operator_auth_enabled", False)
    for origin in (None, "http://api.example"):
        monkeypatch.setattr(settings, "public_base_url", origin)
        with pytest.raises(RuntimeError, match="HTTPS"):
            require_production_operator_authentication()
    monkeypatch.setattr(settings, "public_base_url", "https://api.example")
    require_production_operator_authentication()
    monkeypatch.setattr(settings, "app_env", "PROD")
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    with pytest.raises(RuntimeError, match="MFA"):
        require_production_operator_authentication()


@pytest.mark.parametrize("previous", ["x" * 32, "short"])
def test_invalid_retiring_key_rejected(previous):
    with pytest.raises(ValueError, match="distinct"):
        Settings(**valid_operator_auth_values(), workos_previous_cookie_password=previous)
