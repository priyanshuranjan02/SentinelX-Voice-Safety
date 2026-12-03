from contextlib import asynccontextmanager

from fastapi import FastAPI

from src.api.routes.events import router as events_router
from src.api.routes.health import router as health_router
from src.core.config import settings
from src.db.base import Base
from src.db.session import engine


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Development convenience only. Replace with Alembic migrations before production.
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Continuous safety auditing infrastructure for autonomous voice agents.",
    lifespan=lifespan,
)

app.include_router(health_router)
app.include_router(events_router, prefix="/api/v1")
