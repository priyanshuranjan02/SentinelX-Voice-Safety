"""Configuration and pool tests. No server connections or real credentials."""

import ssl
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from redis.connection import SSLConnection
from redis.exceptions import AuthenticationError

from src.api.routes.health import readiness
from src.core import redis_client
from src.core.config import Settings

TLS_URL = "rediss://test-user:synthetic%40marker@cache.example.org:6380/0"


def configuration(env, url):
    return Settings(
        _env_file=None, app_env=env, redis_url=url, producer_credential_authentication_enabled=False
    )


def test_local_default_and_disposable_test_db():
    assert configuration("dev", None).redis_connection_url() == "redis://localhost:6379/0"
    url = "redis://127.0.0.1:6379/15"
    assert configuration("development", url).redis_connection_url() == url


@pytest.mark.parametrize("env", ["staging", "production", "prod"])
def test_nonlocal_requires_url_at_client_startup(monkeypatch, env):
    monkeypatch.setattr(redis_client, "settings", configuration(env, None))
    with pytest.raises(ValueError, match="REDIS_URL is required"):
        redis_client.create_redis_client()


@pytest.mark.parametrize("env", ["staging", "production", "prod"])
@pytest.mark.parametrize("url", [
    "", "redis://test:marker@localhost/0", "rediss://cache", "rediss://:marker@cache",
    "rediss://user@cache", "rediss://user:%20@cache", "rediss://%64efault:marker@cache",
    "rediss://user:marker@", "rediss://user:marker@cache:65536", "rediss://user:marker@cache:abc",
    "rediss://user:marker@cache:/0", "rediss://user:marker@bad_host",
    "rediss://user:marker@host@cache", "rediss://user:marker%zz@cache", "unix:///tmp/redis",
    TLS_URL + "?ssl_cert_reqs=none", TLS_URL + "?ssl_check_hostname=false",
    TLS_URL + "?decode_responses=true", TLS_URL + "#marker", TLS_URL + "/1",
])
def test_invalid_configuration_is_rejected_without_credentials(env, url):
    with pytest.raises(ValidationError, match="REDIS_URL") as error:
        configuration(env, url)
    assert "marker" not in str(error.value)


@pytest.mark.parametrize("decode", [True, False])
def test_verified_tls_pool_preserves_response_mode(monkeypatch, decode):
    config = configuration("production", TLS_URL)
    assert "marker" not in repr(config)
    assert "redis_url" not in config.model_dump()
    monkeypatch.setattr(redis_client, "settings", config)
    with redis_client.create_redis_client(decode_responses=decode) as client:
        pool = client.connection_pool
        assert pool.connection_class is SSLConnection
        assert pool.connection_kwargs["ssl_cert_reqs"] == "required"
        assert pool.connection_kwargs["ssl_check_hostname"] is True
        assert pool.connection_kwargs["username"] == "test-user"
        assert pool.connection_kwargs["password"] == "synthetic@marker"
        connection = pool.make_connection()  # Instantiation only, no socket.
        assert connection.check_hostname is True
        assert connection.cert_reqs == ssl.CERT_REQUIRED
        assert pool.get_encoder().decode_responses is decode
        assert "marker" not in repr(client)


def test_readiness_hides_redis_credentials(caplog):
    def ping():
        raise AuthenticationError(TLS_URL)

    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(redis_client=SimpleNamespace(ping=ping))))
    with pytest.raises(HTTPException) as error:
        readiness(request, SimpleNamespace(execute=lambda _: None))
    assert error.value.status_code == 503
    assert error.value.detail["dependencies"]["redis"] == "unavailable"
    assert "marker" not in str(error.value.detail) + caplog.text
