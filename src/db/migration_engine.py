"""Connection policy for Alembic, isolated from request-serving OLTP sessions."""

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.pool import NullPool

from src.core.config import settings


def create_migration_engine() -> Engine:
    """Create an unpooled DDL connection with bounded establishment time only.

    Schema DDL may run longer than OLTP statement/lock limits, so migration
    connections intentionally do not inherit those application options.
    """
    return create_engine(
        settings.database_url,
        poolclass=NullPool,
        connect_args={"connect_timeout": settings.migration_connect_timeout_seconds},
    )
