import json
import time
from datetime import datetime, timezone

from redis import Redis
from sqlalchemy import select

from src.core.config import settings
from src.db.models import OutboxRecord
from src.db.session import SessionLocal


def publish_pending_batch(batch_size: int = 100) -> int:
    published = 0
    redis = Redis.from_url(settings.redis_url, decode_responses=True)
    try:
        with SessionLocal.begin() as db:
            rows = db.scalars(
                select(OutboxRecord)
                .where(OutboxRecord.published_at.is_(None))
                .order_by(OutboxRecord.id)
                .limit(batch_size)
            ).all()
            for row in rows:
                redis.xadd(
                    settings.redis_stream_key,
                    {"event_id": row.event_id, "payload": json.dumps(row.payload)},
                )
                row.published_at = datetime.now(timezone.utc)
                published += 1
    finally:
        redis.close()
    return published


def main():
    while True:
        try:
            publish_pending_batch()
        except Exception:
            # Replace with structured logging and bounded exponential backoff.
            time.sleep(2)
        time.sleep(0.5)


if __name__ == "__main__":
    main()
