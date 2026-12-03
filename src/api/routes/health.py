from fastapi import APIRouter, Depends
from redis import Redis
from sqlalchemy import text
from sqlalchemy.orm import Session

from src.core.config import settings
from src.db.session import get_db

router = APIRouter(tags=["health"])


@router.get("/health/live")
def liveness():
    return {"status": "alive", "service": settings.app_name}


@router.get("/health/ready")
def readiness(db: Session = Depends(get_db)):
    db.execute(text("SELECT 1"))
    redis = Redis.from_url(settings.redis_url, socket_connect_timeout=2)
    try:
        redis.ping()
    finally:
        redis.close()
    return {"status": "ready", "dependencies": {"postgres": "ok", "redis": "ok"}}
