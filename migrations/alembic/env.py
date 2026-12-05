from alembic import context

from src.core.config import settings
from src.db.base import Base
from src.db import models  # noqa: F401 - register metadata tables
from src.db.migration_engine import create_migration_engine

config = context.config
config.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=settings.database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        output_buffer=config.output_buffer,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection_from_config = config.attributes.get("connection")
    if connection_from_config is not None:
        do_run_migrations(connection_from_config)
        return
    # Migration DDL can exceed OLTP limits; use an isolated, unpooled engine.
    migration_engine = create_migration_engine()
    try:
        with migration_engine.connect() as connection:
            do_run_migrations(connection)
    finally:
        migration_engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
