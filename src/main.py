from contextlib import asynccontextmanager

from fastapi import FastAPI

from src.api.routes.events import router as events_router
from src.api.routes.facts import router as facts_router
from src.api.routes.health import router as health_router
from src.api.routes.incidents import router as incidents_router
from src.core.config import settings
from src.core.redis_client import create_redis_client
from src.db.session import engine


@asynccontextmanager
async def lifespan(app: FastAPI):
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

app.include_router(health_router)
app.include_router(events_router, prefix="/api/v1")
app.include_router(facts_router, prefix="/api/v1")
app.include_router(incidents_router, prefix="/api/v1")
