"""Transaction-scoped model lifecycle lock shared by risk writers and workers."""

from sqlalchemy import text
from sqlalchemy.orm import Session


def lock_risk_model_identity(
    db: Session, model_scope: str, model_scope_id: str, model_id: str, model_version: int
) -> None:
    """Serialize approval/revocation with projections without model UPDATE rights."""
    components = (model_scope, model_scope_id, model_id, str(model_version))
    key = "risk-model-lifecycle:" + "".join(f"{len(value)}:{value}:" for value in components)
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": key},
    )
