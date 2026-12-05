from fastapi import APIRouter, Depends, HTTPException, Request
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from src.core.config import settings
from src.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health/live")
def liveness():
    return {"status": "alive", "service": settings.app_name}


@router.get("/health/ready")
def readiness(request: Request, db: Session = Depends(get_db)):
    dependencies = {"postgres": "ok", "redis": "ok"}
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        dependencies["postgres"] = "unavailable"
    try:
        request.app.state.redis_client.ping()
    except (RedisError, OSError):
        dependencies["redis"] = "unavailable"
    if "unavailable" in dependencies.values():
        raise HTTPException(
            status_code=503,
            detail={"status": "not_ready", "dependencies": dependencies},
        )
    return {"status": "ready", "dependencies": {"postgres": "ok", "redis": "ok"}}
