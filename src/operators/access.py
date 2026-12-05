"""Tenant membership lookup and explicit role authorization."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from src.db.models import OperatorIdentity, TenantOperatorMembership, TenantOperatorRoleGrant
from src.operators.identity import OperatorPrincipal


class OperatorAccessDenied(Exception):
    """The verified principal has no active membership or required role."""


class UnsafeRuntimeDatabaseRole(Exception):
    """The connection is a superuser, BYPASSRLS role, or protected-table owner."""


@dataclass(frozen=True, slots=True)
class OperatorContext:
    principal: OperatorPrincipal
    operator_id: UUID
    tenant_id: str
    roles: frozenset[str]


def require_safe_runtime_role(db: Session, *, protected_tables: tuple[str, ...]) -> None:
    """Fail closed if RLS could be bypassed by the active database role."""
    role = db.execute(
        text(
            "SELECT rolname, rolsuper, rolbypassrls "
            "FROM pg_roles WHERE rolname = current_user"
        )
    ).mappings().one_or_none()
    if role is None or role["rolsuper"] or role["rolbypassrls"]:
        raise UnsafeRuntimeDatabaseRole("runtime database role bypasses row-level security")

    for table in protected_tables:
        table_owner = db.scalar(
            text(
                "SELECT pg_get_userbyid(relowner) FROM pg_class "
                "WHERE oid = to_regclass(:table_name)"
            ),
            {"table_name": table},
        )
        if table_owner is None or table_owner == role["rolname"]:
            raise UnsafeRuntimeDatabaseRole(
                f"runtime database role owns or cannot resolve protected table {table}"
            )


def resolve_operator_context(
    db: Session,
    *,
    principal: OperatorPrincipal,
    tenant_id: str,
    required_roles: frozenset[str],
    protected_tables: tuple[str, ...] = (
        "tenant_operator_memberships",
        "tenant_operator_role_grants",
    ),
) -> OperatorContext:
    """Resolve an active membership and set transaction-local RLS context.

    The verified issuer/subject identifies the operator. The requested tenant is
    considered only after resolving that identity, and RLS must confirm a stored
    membership before app.tenant_id is set.
    """
    tenant_id = tenant_id.strip()
    if not tenant_id:
        raise OperatorAccessDenied("tenant membership is required")
    if not required_roles:
        raise ValueError("at least one required role must be provided")

    require_safe_runtime_role(db, protected_tables=protected_tables)
    identity = db.scalar(
        select(OperatorIdentity).where(
            OperatorIdentity.issuer == principal.issuer,
            OperatorIdentity.subject == principal.subject,
            OperatorIdentity.is_active.is_(True),
            OperatorIdentity.revoked_at.is_(None),
        )
    )
    if identity is None:
        raise OperatorAccessDenied("operator identity is not provisioned")

    db.execute(
        text("SELECT set_config('app.operator_id', :operator_id, true)"),
        {"operator_id": str(identity.operator_id)},
    )
    membership = db.scalar(
        select(TenantOperatorMembership).where(
            TenantOperatorMembership.tenant_id == tenant_id,
            TenantOperatorMembership.operator_id == identity.operator_id,
            TenantOperatorMembership.is_active.is_(True),
            TenantOperatorMembership.revoked_at.is_(None),
        )
    )
    if membership is None:
        raise OperatorAccessDenied("operator has no active membership for this tenant")

    role_rows = db.scalars(
        select(TenantOperatorRoleGrant.role).where(
            TenantOperatorRoleGrant.tenant_id == tenant_id,
            TenantOperatorRoleGrant.operator_id == identity.operator_id,
            TenantOperatorRoleGrant.revoked_at.is_(None),
        )
    ).all()
    roles = frozenset(role_rows)
    if not roles.intersection(required_roles):
        raise OperatorAccessDenied("operator lacks an explicit role for this operation")

    db.execute(
        text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
        {"tenant_id": tenant_id},
    )
    return OperatorContext(
        principal=principal,
        operator_id=identity.operator_id,
        tenant_id=tenant_id,
        roles=roles,
    )
