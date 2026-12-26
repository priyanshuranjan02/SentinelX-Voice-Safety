import ipaddress
import re
from urllib.parse import unquote, urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


OPERATOR_JWT_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384"})


def _canonical_origin_hostname(hostname: str, netloc: str) -> str:
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        if ":" in hostname or "%" in hostname:
            raise ValueError("ALLOWED_ORIGINS entries must contain a valid hostname") from None
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("ALLOWED_ORIGINS entries must contain a valid hostname") from None
        labels = ascii_hostname[:-1].split(".") if ascii_hostname.endswith(".") else ascii_hostname.split(".")
        if (
            not ascii_hostname
            or len(ascii_hostname) > 254
            or not labels
            or any(
                not label
                or len(label) > 63
                or not label[0].isalnum()
                or not label[-1].isalnum()
                or any(not (character.isalnum() or character == "-") for character in label)
                for label in labels
            )
            or re.fullmatch(r"[0-9.]+", ascii_hostname)
        ):
            raise ValueError("ALLOWED_ORIGINS entries must contain a valid hostname")
        return ascii_hostname.lower()

    if address.version == 6 and not netloc.startswith("["):
        raise ValueError("ALLOWED_ORIGINS entries must contain a valid hostname")
    return address.compressed.lower()


class Settings(BaseSettings):
    app_name: str = "SentinelX"
    app_env: str
    log_level: str = "INFO"
    database_url: str = "postgresql+psycopg://sentinelx_runtime@localhost:5432/sentinelx"
    migration_database_url: SecretStr | None = None
    redis_url: SecretStr | None = Field(default=None, exclude=True, repr=False)
    redis_stream_key: str = "sentinelx:voice-events"
    redis_socket_timeout: float = 2.0
    outbox_lease_seconds: int = 60
    outbox_batch_size: int = 5
    outbox_max_attempts: int = 8
    outbox_backoff_base_seconds: float = 1.0
    outbox_backoff_max_seconds: float = 30.0
    outbox_poll_interval_seconds: float = 0.5
    outbox_shutdown_timeout_seconds: float = 15.0
    outbox_reconcile_interval_seconds: float = Field(default=60.0, gt=0)
    outbox_reconcile_batch_size: int = Field(default=100, gt=0)
    outbox_health_log_interval_seconds: float = Field(default=60.0, gt=0)
    migration_connect_timeout_seconds: int = 10
    consumer_group_name: str = "sentinelx-policy-evaluators"
    consumer_name: str | None = None
    consumer_batch_size: int = 10
    consumer_block_ms: int = 1000
    consumer_claim_idle_ms: int = 30000
    consumer_recovery_interval_seconds: float = 5.0
    consumer_max_attempts: int = 5
    consumer_backoff_base_seconds: float = 1.0
    consumer_backoff_max_seconds: float = 30.0
    consumer_shutdown_timeout_seconds: float = 15.0
    consumer_dead_letter_stream: str = "sentinelx:voice-events:dead-letter"
    risk_model_scope: str | None = None
    risk_model_scope_id: str | None = None
    risk_model_id: str | None = None
    risk_model_version: int | None = None
    risk_generation_batch_size: int = Field(default=25, gt=0)
    risk_generation_max_attempts: int = Field(default=5, gt=0)
    producer_credential_pepper: SecretStr | None = None
    producer_credential_authentication_enabled: bool = True
    credential_issuer_database_url: SecretStr | None = None
    policy_admin_database_url: SecretStr | None = None
    risk_admin_database_url: SecretStr | None = None
    event_ingest_ip_requests_per_minute: int = Field(default=300, gt=0)
    event_ingest_credential_requests_per_minute: int = Field(default=120, gt=0)
    fact_ingest_ip_requests_per_minute: int = Field(default=300, gt=0)
    fact_ingest_credential_requests_per_minute: int = Field(default=120, gt=0)
    operator_provisioning_database_url: SecretStr | None = None
    workos_api_key: SecretStr | None = None
    workos_client_id: str | None = None
    workos_redirect_uri: str | None = None
    workos_cookie_password: SecretStr | None = None
    workos_previous_cookie_password: SecretStr | None = None
    operator_auth_issuer: str | None = None
    operator_auth_jwks_url: str | None = None
    operator_auth_audience: str | None = None
    operator_auth_allowed_algorithms: str = "RS256"
    public_base_url: str | None = None
    operator_frontend_url: str | None = None
    allowed_origins: str = ""
    operator_session_idle_ttl_seconds: int = Field(default=1800, gt=0)
    operator_session_absolute_ttl_seconds: int = Field(default=28800, gt=0)
    operator_auth_enabled: bool = False
    require_safe_runtime_role: bool = True
    allow_unsafe_runtime_role_for_local_development: bool = False

    @field_validator("app_env")
    @classmethod
    def validate_environment(cls, value: str) -> str:
        env = value.strip().lower()
        if env not in {"development", "dev", "staging", "production", "prod"}:
            raise ValueError("APP_ENV must explicitly identify development, staging or production")
        return env

    @field_validator("consumer_name", mode="before")
    @classmethod
    def normalize_consumer_name(cls, value):
        if value is None or not str(value).strip():
            return None
        return str(value).strip()

    @field_validator("producer_credential_pepper", mode="before")
    @classmethod
    def validate_producer_credential_pepper(cls, value):
        if value is None or (isinstance(value, str) and not value.strip()):
            return None
        if isinstance(value, str):
            try:
                decoded = bytes.fromhex(value)
            except ValueError as exc:
                raise ValueError("PRODUCER_CREDENTIAL_PEPPER must be 64 hexadecimal characters") from exc
            if len(decoded) != 32:
                raise ValueError("PRODUCER_CREDENTIAL_PEPPER must be 64 hexadecimal characters")
            return value
        return value

    @model_validator(mode="after")
    def validate_outbox_timeouts(self):
        minimum = self.redis_socket_timeout + 3.0
        if self.outbox_lease_seconds <= minimum:
            raise ValueError(
                f"outbox_lease_seconds must exceed redis_socket_timeout + 3 seconds ({minimum})"
            )
        if (
            self.app_env.lower() in {"production", "prod"}
            and self.producer_credential_authentication_enabled
            and self.producer_credential_pepper is None
        ):
            raise ValueError("PRODUCER_CREDENTIAL_PEPPER is required in production")
        if self.operator_auth_enabled:
            missing = [
                name for name, value in (
                    ("WORKOS_API_KEY", self.workos_api_key),
                    ("WORKOS_CLIENT_ID", self.workos_client_id),
                    ("WORKOS_REDIRECT_URI", self.workos_redirect_uri),
                    ("WORKOS_COOKIE_PASSWORD", self.workos_cookie_password),
                    ("OPERATOR_AUTH_ISSUER", self.operator_auth_issuer),
                    ("OPERATOR_AUTH_JWKS_URL", self.operator_auth_jwks_url),
                    ("OPERATOR_AUTH_AUDIENCE", self.operator_auth_audience),
                    ("PUBLIC_BASE_URL", self.public_base_url),
                    ("OPERATOR_FRONTEND_URL", self.operator_frontend_url),
                ) if value is None or not (
                    value.get_secret_value() if isinstance(value, SecretStr) else value
                ).strip()
            ]
            if missing:
                raise ValueError(
                    "OPERATOR_AUTH_ENABLED requires: " + ", ".join(missing)
                )
            if any(item.strip() not in OPERATOR_JWT_ALGORITHMS
                   for item in self.operator_auth_allowed_algorithms.split(",")):
                raise ValueError("OPERATOR_AUTH_ALLOWED_ALGORITHMS contains an unsupported algorithm")
            if len(self.workos_cookie_password.get_secret_value().strip()) < 32:
                raise ValueError("WORKOS_COOKIE_PASSWORD must contain at least 32 characters")
            previous = self.workos_previous_cookie_password
            if previous and previous.get_secret_value() and (
                len(previous.get_secret_value().strip()) < 32 or previous == self.workos_cookie_password
            ):
                raise ValueError("Previous session encryption key must be strong and distinct")
            if not self.allowed_origin_list:
                raise ValueError("OPERATOR_AUTH_ENABLED requires at least one exact ALLOWED_ORIGINS entry")

            public = urlsplit(self.public_base_url)
            frontend = urlsplit(self.operator_frontend_url)
            redirect = urlsplit(self.workos_redirect_uri)

            if (
                public.scheme not in {"http", "https"} or not public.netloc
                or public.username is not None or public.password is not None
                or public.path not in {"", "/"} or public.query or public.fragment
            ):
                raise ValueError("PUBLIC_BASE_URL must be an exact origin")

            if self.app_env not in {"dev", "development"} and public.scheme != "https":
                raise ValueError("PUBLIC_BASE_URL must use HTTPS in production and staging")

            if (
                frontend.scheme not in {"http", "https"} or not frontend.netloc
                or frontend.username is not None or frontend.password is not None
                or frontend.path not in {"", "/"} or frontend.query or frontend.fragment
            ):
                raise ValueError("OPERATOR_FRONTEND_URL must be an exact origin")

            if self.app_env not in {"dev", "development"} and frontend.scheme != "https":
                raise ValueError("OPERATOR_FRONTEND_URL must use HTTPS in production and staging")

            issuer = urlsplit(self.operator_auth_issuer)
            jwks = urlsplit(self.operator_auth_jwks_url)

            if (
                issuer.scheme != "https" or not issuer.netloc or issuer.username or issuer.password
                or issuer.query or issuer.fragment
            ):
                raise ValueError("OPERATOR_AUTH_ISSUER must be an exact HTTPS issuer URL")

            if (
                jwks.scheme != "https" or not jwks.netloc or jwks.username or jwks.password
                or jwks.query or jwks.fragment
            ):
                raise ValueError("OPERATOR_AUTH_JWKS_URL must be an exact HTTPS URL")

            if (
                redirect.scheme != public.scheme or redirect.netloc != public.netloc
                or redirect.path != "/api/v1/operator/auth/callback"
                or redirect.query or redirect.fragment or redirect.username or redirect.password
            ):
                raise ValueError(
                    "WORKOS_REDIRECT_URI must exactly match PUBLIC_BASE_URL plus "
                    "/api/v1/operator/auth/callback"
                )

        env = self.app_env.strip().lower()
        if env in {"production", "prod"} and self.operator_auth_enabled:
            raise ValueError(
                "Production operator authentication requires a verified MFA assurance contract"
            )
        if not self.require_safe_runtime_role and not (
            env in {"development", "dev"} and self.allow_unsafe_runtime_role_for_local_development
        ):
            raise ValueError(
                "REQUIRE_SAFE_RUNTIME_ROLE may be disabled only in local development "
                "with ALLOW_UNSAFE_RUNTIME_ROLE_FOR_LOCAL_DEVELOPMENT=true"
            )

        origins = [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]
        if "*" in origins or any("*" in origin for origin in origins):
            raise ValueError("ALLOWED_ORIGINS must contain exact origins; wildcards are not allowed")

        canonical_origins = set()
        for origin in origins:
            try:
                parsed = urlsplit(origin)
                port = parsed.port
                hostname = parsed.hostname
            except ValueError:
                raise ValueError("ALLOWED_ORIGINS entries must have a valid hostname and port") from None

            if hostname is None:
                raise ValueError("ALLOWED_ORIGINS entries must contain a valid hostname")
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("ALLOWED_ORIGINS entries must be exact scheme and host origins")
            if env not in {"dev", "development"} and parsed.scheme != "https":
                raise ValueError("ALLOWED_ORIGINS entries must use HTTPS in production and staging")

            authority = parsed.netloc.rsplit("@", 1)[-1]
            if authority.endswith(":"):
                raise ValueError("ALLOWED_ORIGINS entries must have a valid hostname and port")

            canonical_hostname = _canonical_origin_hostname(hostname, parsed.netloc)
            if port is not None and not 1 <= port <= 65535:
                raise ValueError("ALLOWED_ORIGINS ports must be between 1 and 65535")

            scheme = parsed.scheme.lower()
            default_port = 80 if scheme == "http" else 443
            host_authority = f"[{canonical_hostname}]" if ":" in canonical_hostname else canonical_hostname
            port_suffix = f":{port}" if port is not None and port != default_port else ""
            serialized_origin = f"{scheme}://{host_authority}{port_suffix}"

            if origin != serialized_origin:
                raise ValueError("ALLOWED_ORIGINS entries must use canonical origin serialization")

            effective_port = port if port is not None else default_port
            canonical_origin = (scheme, canonical_hostname, effective_port)
            if canonical_origin in canonical_origins:
                raise ValueError("ALLOWED_ORIGINS must not contain duplicate equivalent origins")
            canonical_origins.add(canonical_origin)

        risk_identity = (
            self.risk_model_scope,
            self.risk_model_scope_id,
            self.risk_model_id,
            self.risk_model_version,
        )
        if any(value is not None for value in risk_identity) and not all(
            value is not None for value in risk_identity
        ):
            raise ValueError("Risk model selection must specify scope, scope ID, model ID, and version together")
        if self.risk_model_scope not in (None, "platform", "tenant"):
            raise ValueError("RISK_MODEL_SCOPE must be platform or tenant")
        if self.risk_model_scope == "platform" and self.risk_model_scope_id != "platform":
            raise ValueError("Platform risk model scope ID must be 'platform'")
        if self.risk_model_version is not None and self.risk_model_version < 1:
            raise ValueError("RISK_MODEL_VERSION must be positive")

        # Database-only processes do not receive Redis credentials.
        if self.redis_url is not None:
            self.redis_connection_url()
        return self

    def redis_connection_url(self) -> str:
        local = self.app_env in {"dev", "development"}
        raw = self.redis_url
        if raw is None:
            if local:
                return "redis://localhost:6379/0"
            raise ValueError("REDIS_URL is required for non-local Redis clients")
        url = raw.get_secret_value() if isinstance(raw, SecretStr) else raw
        # redis-py gives query options precedence over TLS and binary response settings.
        if "?" in url or "#" in url:
            raise ValueError("REDIS_URL cannot override TLS or binary response options")
        try:
            if re.search(r"[\x00-\x20\x7f\\]|%(?![0-9a-fA-F]{2})", url):
                raise ValueError
            parsed = urlsplit(url)
            authority = parsed.netloc.rsplit("@", 1)[-1]
            if (
                not url.startswith(("redis://", "rediss://"))
                or not parsed.hostname
                or "%" in authority
                or parsed.netloc.count("@") > 1
                or parsed.port == 0
                or not re.fullmatch(r"(?:\[[^\]]+\]|[^:\[\]]+)(?::[0-9]{1,5})?", authority)
                or not re.fullmatch(r"/?(?:0|[1-9][0-9]{0,8})?", parsed.path)
            ):
                raise ValueError
            _canonical_origin_hostname(parsed.hostname, authority)
            username = unquote(parsed.username or "", errors="strict")
            password = unquote(parsed.password or "", errors="strict")
            if re.search(r"[\x00-\x1f\x7f]", username + password):
                raise ValueError
            if not local and (
                parsed.scheme != "rediss"
                or not username.strip()
                or username.lower() == "default"
                or not password.strip()
            ):
                raise ValueError
        except ValueError:
            raise ValueError(
                "Invalid REDIS_URL. Outside development use rediss:// with a named ACL user and password"
            ) from None
        return url

    @property
    def allowed_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)


settings = Settings()
