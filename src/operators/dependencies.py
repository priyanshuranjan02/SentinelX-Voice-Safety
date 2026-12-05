"""FastAPI dependency factory for tenant-scoped operator roles."""

from collections.abc import Callable

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from src.db.session import get_db
from src.operators.access import (
    OperatorAccessDenied,
    OperatorContext,
    UnsafeRuntimeDatabaseRole,
    resolve_operator_context,
)
from src.operators.identity import OperatorPrincipal, get_operator_principal


def require_operator_roles(*roles: str) -> Callable:
    """Require a verified principal and an explicit allowed tenant role."""
    allowed = frozenset(roles)
    if not allowed:
        raise ValueError("at least one allowed role is required")

    async def dependency(
        request: Request,
        principal: OperatorPrincipal = Depends(get_operator_principal),
        tenant_id: str = Header(alias="X-Tenant-ID"),
        db: Session = Depends(get_db),
    ) -> OperatorContext:
        try:
            context = resolve_operator_context(
                db,
                principal=principal,
                tenant_id=tenant_id,
                required_roles=allowed,
                protected_tables=(
                    "tenant_operator_memberships",
                    "tenant_operator_role_grants",
                    "incidents",
                    "incident_case_links",
                    "incident_events",
                ),
            )
        except OperatorAccessDenied as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Operator is not authorized for this tenant operation",
            ) from exc
        except UnsafeRuntimeDatabaseRole as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Tenant authorization is not safely configured",
            ) from exc
        request.state.operator_context = context
        return context

    return dependency
