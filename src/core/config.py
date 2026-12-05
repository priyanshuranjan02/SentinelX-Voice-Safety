from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "SentinelX"
    app_env: str = "development"
    log_level: str = "INFO"
    database_url: str = "postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
    redis_url: str = "redis://localhost:6379/0"
    redis_stream_key: str = "sentinelx:voice-events"
    redis_socket_timeout: float = 2.0
    outbox_lease_seconds: int = 60
    outbox_batch_size: int = 5
    outbox_max_attempts: int = 8
    outbox_backoff_base_seconds: float = 1.0
    outbox_backoff_max_seconds: float = 30.0
    outbox_poll_interval_seconds: float = 0.5
    outbox_shutdown_timeout_seconds: float = 15.0
    redis_stream_maxlen: int = 1000000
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
    operator_provisioning_database_url: SecretStr | None = None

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
        # Claim renewal occurs before Redis I/O; keep a lease longer than the bounded
        # Redis operation and acknowledgement database operation plus a safety margin.
        minimum = self.redis_socket_timeout + 3.0
        if self.outbox_lease_seconds <= minimum:
            raise ValueError(
                f"outbox_lease_seconds must exceed redis_socket_timeout + 3 seconds ({minimum})"
            )
        if self.app_env.lower() in {"production", "prod"} and self.producer_credential_pepper is None:
            raise ValueError("PRODUCER_CREDENTIAL_PEPPER is required in production")
        risk_identity = (self.risk_model_scope, self.risk_model_scope_id, self.risk_model_id, self.risk_model_version)
        if any(value is not None for value in risk_identity) and not all(value is not None for value in risk_identity):
            raise ValueError("Risk model selection must specify scope, scope ID, model ID, and version together")
        if self.risk_model_scope not in (None, "platform", "tenant"):
            raise ValueError("RISK_MODEL_SCOPE must be platform or tenant")
        if self.risk_model_scope == "platform" and self.risk_model_scope_id != "platform":
            raise ValueError("Platform risk model scope ID must be 'platform'")
        if self.risk_model_version is not None and self.risk_model_version < 1:
            raise ValueError("RISK_MODEL_VERSION must be positive")
        return self

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
