from alembic import context

from src.core.config import settings
from src.db.base import Base
from src.db import models  # noqa: F401 - register metadata tables
from src.db.migration_engine import (
    create_migration_engine,
    validate_migration_connection,
    validate_migration_database_url,
)

config = context.config
if settings.migration_database_url is None:
    raise RuntimeError("MIGRATION_DATABASE_URL must be configured; no runtime URL fallback is allowed")
_migration_url = settings.migration_database_url.get_secret_value()
validate_migration_database_url(_migration_url)
config.set_main_option("sqlalchemy.url", _migration_url.replace("%", "%%"))
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=_migration_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        output_buffer=config.output_buffer,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection) -> None:
    # This also guards programmatic Alembic calls that inject an already-created
    # SQLAlchemy connection instead of using create_migration_engine().
    validate_migration_connection(connection)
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
