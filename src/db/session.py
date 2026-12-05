from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from src.core.config import settings

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    pool_timeout=1,
    connect_args={
        "connect_timeout": 2,
        "options": "-c statement_timeout=2000 -c lock_timeout=1000",
    },
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
