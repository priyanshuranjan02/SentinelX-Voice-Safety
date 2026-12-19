"""Fail-closed database ownership checks shared by the API and workers."""

from src.core.config import settings
from src.db.session import SessionLocal
from src.operators.access import (
    RUNTIME_PROTECTED_TABLES,
    require_migrator_owned_integrity_tables,
    require_safe_runtime_role,
)


def preflight_runtime_database(*, expected_role: str = "sentinelx_runtime") -> None:
    """Verify the connected process role before it serves or processes work.

    The only opt-out is the explicitly configured local-development exception
    validated by ``Settings``. Production and other deployments fail closed.
    """
    if not settings.require_safe_runtime_role:
        return

    with SessionLocal() as db:
        require_safe_runtime_role(
            db,
            protected_tables=RUNTIME_PROTECTED_TABLES,
            expected_role=expected_role,
        )
        require_migrator_owned_integrity_tables(db)
