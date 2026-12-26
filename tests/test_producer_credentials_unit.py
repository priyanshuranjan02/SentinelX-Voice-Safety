import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy.engine import make_url

from src.core.config import Settings
from src.facts import credentials
from src.facts.credentials import (
    CredentialConfigurationError,
    CredentialIssuerDatabaseConfigurationError,
    pepper_bytes,
)


def test_producer_pepper_requires_256_bit_hex_value():
    assert pepper_bytes("ab" * 32) == bytes.fromhex("ab" * 32)
    with pytest.raises(CredentialConfigurationError):
        pepper_bytes("short")


def test_production_settings_require_a_credential_pepper():
    with pytest.raises(ValidationError, match="PRODUCER_CREDENTIAL_PEPPER is required"):
        Settings(app_env="production")
    configured = Settings(
        app_env="production", producer_credential_pepper="cd" * 32,
        redis_url="rediss://test-user:synthetic@cache.example.org/0",
    )
    assert isinstance(configured.producer_credential_pepper, SecretStr)


def test_runtime_settings_cannot_disable_producer_authentication_without_pepper():
    with pytest.raises(ValidationError, match="PRODUCER_CREDENTIAL_PEPPER is required"):
        Settings(
            app_env="production",
            producer_credential_authentication_enabled=True,
        )


def test_issuer_database_url_is_required_and_must_use_issuer_role(monkeypatch):
    monkeypatch.setattr(credentials.settings, "credential_issuer_database_url", None)
    with pytest.raises(CredentialIssuerDatabaseConfigurationError, match="CREDENTIAL_ISSUER_DATABASE_URL"):
        credentials._credential_issuer_session_factory()

    monkeypatch.setattr(
        credentials.settings,
        "credential_issuer_database_url",
        SecretStr("postgresql+psycopg://sentinelx_runtime@db.invalid/sentinelx"),
    )
    with pytest.raises(CredentialIssuerDatabaseConfigurationError, match="credential-issuer role"):
        credentials._credential_issuer_session_factory()


def test_credential_cli_uses_issuer_database_not_runtime(monkeypatch):
    created = []
    disposed = []

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeEngine:
        def dispose(self):
            disposed.append(True)

    issuer_url = "postgresql+psycopg://sentinelx_credential_issuer@issuer-db.invalid/sentinelx"
    monkeypatch.setattr(credentials.settings, "credential_issuer_database_url", SecretStr(issuer_url))
    monkeypatch.setattr(
        credentials.settings,
        "database_url",
        "postgresql+psycopg://sentinelx_runtime@runtime-db.invalid/sentinelx",
    )

    def fake_create_engine(url, **_kwargs):
        created.append(make_url(url).username)
        return FakeEngine()

    monkeypatch.setattr(credentials, "create_engine", fake_create_engine)
    monkeypatch.setattr(credentials, "sessionmaker", lambda **_kwargs: FakeSession)
    monkeypatch.setattr(credentials, "revoke_producer_credential", lambda _db, _credential_id: True)
    monkeypatch.setattr("sys.argv", ["sentinelx-credentials", "revoke", "--credential-id", "pc_test"])

    credentials.main()

    assert created == ["sentinelx_credential_issuer"]
    assert disposed == [True]


def test_runtime_session_engine_uses_runtime_database_setting():
    from src.db.session import engine

    assert make_url(engine.url) == make_url(credentials.settings.database_url)


def test_api_producer_auth_startup_requires_pepper_and_enabled_authentication(monkeypatch):
    from src import main as main_module

    monkeypatch.setattr(main_module.settings, "producer_credential_authentication_enabled", True)
    monkeypatch.setattr(main_module.settings, "producer_credential_pepper", None)
    with pytest.raises(RuntimeError, match="producer credential authentication is not configured"):
        main_module.require_api_producer_authentication()

    monkeypatch.setattr(main_module.settings, "producer_credential_pepper", SecretStr("ab" * 32))
    monkeypatch.setattr(main_module.settings, "producer_credential_authentication_enabled", False)
    with pytest.raises(RuntimeError, match="must be enabled for the API"):
        main_module.require_api_producer_authentication()


@pytest.mark.parametrize("value", ["not-hex", "aa", "bb" * 31])
def test_settings_reject_malformed_pepper(value):
    with pytest.raises(ValidationError, match="64 hexadecimal characters"):
        Settings(producer_credential_pepper=value)
