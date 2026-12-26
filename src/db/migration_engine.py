"""Connection policy for Alembic, isolated from request-serving OLTP sessions."""

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.pool import NullPool

from src.core.config import settings

MIGRATOR_ROLE = "sentinelx_migrator"


def validate_migration_database_url(configured_url: str | URL) -> URL:
    """Require a PostgreSQL URL that authenticates as the migration role."""
    try:
        url = make_url(configured_url)
    except (ArgumentError, TypeError, ValueError):
        raise RuntimeError(
            f"MIGRATION_DATABASE_URL must use PostgreSQL role {MIGRATOR_ROLE}"
        ) from None
    if url.get_backend_name() != "postgresql" or url.username != MIGRATOR_ROLE:
        raise RuntimeError(
            f"MIGRATION_DATABASE_URL must use PostgreSQL role {MIGRATOR_ROLE}"
        )
    return url


def validate_migration_connection(connection) -> None:
    """Validate the configured and authenticated identity before running DDL."""
    try:
        url = connection.engine.url
    except AttributeError:
        raise RuntimeError(
            f"Alembic connection must use PostgreSQL role {MIGRATOR_ROLE}"
        ) from None
    try:
        validate_migration_database_url(url)
    except RuntimeError:
        raise RuntimeError(
            f"Alembic connection must use PostgreSQL role {MIGRATOR_ROLE}"
        ) from None

    try:
        caller_transaction = connection.get_transaction()
    except Exception:
        raise RuntimeError(
            f"Unable to verify authenticated PostgreSQL role {MIGRATOR_ROLE} for Alembic connection"
        ) from None

    try:
        result = connection.execute(text("SELECT session_user, current_user"))
        session_role, effective_role = result.one()
    except Exception:
        if caller_transaction is None:
            _rollback_validation_transaction(connection)
        raise RuntimeError(
            f"Unable to verify authenticated PostgreSQL role {MIGRATOR_ROLE} for Alembic connection"
        ) from None
    if session_role != MIGRATOR_ROLE or effective_role != MIGRATOR_ROLE:
        if caller_transaction is None:
            _rollback_validation_transaction(connection)
        raise RuntimeError(
            f"Alembic connection must authenticate as PostgreSQL role {MIGRATOR_ROLE}"
        )
    if caller_transaction is None:
        _commit_validation_transaction(connection)


def _rollback_validation_transaction(connection) -> None:
    """Roll back only the transaction implicitly started by our identity query."""
    try:
        transaction = connection.get_transaction()
        if transaction is not None and transaction.is_active:
            transaction.rollback()
    except Exception:
        # The caller receives the generic identity-check failure; never mask it.
        pass


def _commit_validation_transaction(connection) -> None:
    """End our read-only identity-query transaction before Alembic configures."""
    try:
        transaction = connection.get_transaction()
        if transaction is not None and transaction.is_active:
            transaction.commit()
    except Exception:
        _rollback_validation_transaction(connection)
        raise RuntimeError(
            f"Unable to verify authenticated PostgreSQL role {MIGRATOR_ROLE} for Alembic connection"
        ) from None


def create_migration_engine() -> Engine:
    """Create an unpooled DDL connection with bounded establishment time only.

    Schema DDL may run longer than OLTP statement/lock limits, so migration
    connections intentionally do not inherit those application options.
    """
    if settings.migration_database_url is None:
        raise RuntimeError("MIGRATION_DATABASE_URL must be configured; no runtime URL fallback is allowed")
    url = validate_migration_database_url(
        settings.migration_database_url.get_secret_value()
    )
    return create_engine(
        url,
        poolclass=NullPool,
        connect_args={"connect_timeout": settings.migration_connect_timeout_seconds},
    )
