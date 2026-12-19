"""Dedicated database engines for trusted administrative command paths."""

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import sessionmaker

from src.core.config import settings


class AdministrativeDatabaseConfigurationError(ValueError):
    """An administrative URL is missing or does not use its dedicated role."""


def _session_factory(configured_url, *, setting_name: str, expected_username: str):
    if configured_url is None or not configured_url.get_secret_value().strip():
        raise AdministrativeDatabaseConfigurationError(
            f"{setting_name.upper()} is required for this administrative command"
        )
    try:
        url = make_url(configured_url.get_secret_value())
    except (ArgumentError, TypeError, ValueError):
        raise AdministrativeDatabaseConfigurationError(
            f"{setting_name.upper()} must use the {expected_username} database role"
        ) from None
    if url.get_backend_name() != "postgresql" or url.username != expected_username:
        raise AdministrativeDatabaseConfigurationError(
            f"{setting_name.upper()} must use the {expected_username} database role"
        )
    try:
        engine = create_engine(
            url,
            pool_pre_ping=True,
            pool_timeout=1,
            connect_args={
                "connect_timeout": 2,
                "options": "-c statement_timeout=5000 -c lock_timeout=3000",
            },
        )
    except (ArgumentError, TypeError, ValueError):
        raise AdministrativeDatabaseConfigurationError(
            f"{setting_name.upper()} must use the {expected_username} database role"
        ) from None
    return engine, sessionmaker(bind=engine, autoflush=False, autocommit=False)


def policy_admin_session_factory(configured_url=None):
    """Return an engine/session factory using only the dedicated policy role."""
    return _session_factory(
        configured_url if configured_url is not None else settings.policy_admin_database_url,
        setting_name="policy_admin_database_url",
        expected_username="sentinelx_policy_admin",
    )


def risk_admin_session_factory(configured_url=None):
    """Return an engine/session factory using only the dedicated risk role."""
    return _session_factory(
        configured_url if configured_url is not None else settings.risk_admin_database_url,
        setting_name="risk_admin_database_url",
        expected_username="sentinelx_risk_admin",
    )
