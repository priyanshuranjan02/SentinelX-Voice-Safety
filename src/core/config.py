from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "SentinelX"
    app_env: str = "development"
    log_level: str = "INFO"
    database_url: str = "postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
    redis_url: str = "redis://localhost:6379/0"
    redis_stream_key: str = "sentinelx:voice-events"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
