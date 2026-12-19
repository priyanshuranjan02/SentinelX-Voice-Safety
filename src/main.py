from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from src.api.routes.events import router as events_router
from src.api.routes.facts import router as facts_router
from src.api.routes.health import router as health_router
from src.api.routes.incidents import router as incidents_router
from src.operators.workos_auth import router as operator_auth_router
from src.core.config import settings
from src.core.redis_client import create_redis_client
from src.db.session import engine
from src.db.runtime_preflight import preflight_runtime_database
from src.facts.credentials import CredentialConfigurationError, pepper_bytes


def add_configured_cors(app: FastAPI, origins: list[str]) -> None:
    """Install exact-origin CORS for the API's cookie-backed operator sessions."""
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        # Cookies are needed by the browser session flow; an empty origin list
        # still denies every cross-origin caller.
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization", "Content-Type", "Idempotency-Key", "X-Tenant-ID",
            "X-Producer-Credential", "X-CSRF-Token"
        ],
    )


def require_api_producer_authentication() -> None:
    """Fail startup unless API producer authentication has its pepper configured."""
    if not settings.producer_credential_authentication_enabled:
        raise RuntimeError("Producer credential authentication must be enabled for the API")
    try:
        pepper_bytes()
    except CredentialConfigurationError as exc:
        raise RuntimeError("API producer credential authentication is not configured") from exc


def require_production_operator_authentication() -> None:
    """Do not let the production API serve protected routes without login."""
    if settings.app_env.strip().lower() in {"production", "prod"} and not settings.operator_auth_enabled:
        raise RuntimeError("OPERATOR_AUTH_ENABLED=true is required for the production API")


@asynccontextmanager
async def lifespan(app: FastAPI):
    require_api_producer_authentication()
    require_production_operator_authentication()
    # Refuse to serve traffic through an unsafe runtime role or ownership layout.
    preflight_runtime_database(expected_role="sentinelx_api")
    redis_client = create_redis_client()
    app.state.redis_client = redis_client
    try:
        yield
    finally:
        try:
            redis_client.close()
        finally:
            engine.dispose()


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Continuous safety auditing infrastructure for autonomous voice agents.",
    lifespan=lifespan,
)
add_configured_cors(app, settings.allowed_origin_list)

app.include_router(health_router)
app.include_router(events_router, prefix="/api/v1")
app.include_router(facts_router, prefix="/api/v1")
app.include_router(incidents_router, prefix="/api/v1")
app.include_router(operator_auth_router, prefix="/api/v1")
