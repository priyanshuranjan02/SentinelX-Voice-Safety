"""Trusted, transaction-bound operator membership provisioning operations."""

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from src.db.models import (
    OperatorAccessEvent,
    OperatorIdentity,
    TenantOperatorMembership,
    TenantOperatorRoleGrant,
)

ALLOWED_ROLES = frozenset({"viewer", "responder", "manager", "tenant_admin"})


def _require_text(value: str, name: str, max_length: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_length:
        raise ValueError(f"{name} must be a nonblank string of at most {max_length} characters")
    return value


def _set_tenant_context(db: Session, tenant_id: str) -> str:
    tenant_id = _require_text(tenant_id, "tenant_id", 128).strip()
    db.execute(
        text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
        {"tenant_id": tenant_id},
    )
    return tenant_id


def lock_operator_identity(db: Session, issuer: str, subject: str) -> None:
    """Serialize identity lifecycle reads/writes without UPDATE rights on identities."""
    identity_lock_key = f"{len(issuer)}:{issuer}{len(subject)}:{subject}"
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:identity_key, 0))"),
        {"identity_key": identity_lock_key},
    )


def provision_operator_membership(
    db: Session,
    *,
    tenant_id: str,
    issuer: str,
    subject: str,
    roles: set[str] | frozenset[str],
    actor_label: str,
    change_reference: str,
) -> tuple[UUID, bool, tuple[str, ...]]:
    """Create identity/membership and explicitly grant roles without self-service.

    The caller owns the transaction. Existing active membership and role grants are
    returned idempotently; revoked rows are never silently reactivated.
    """
    tenant_id = _set_tenant_context(db, tenant_id)
    issuer = _require_text(issuer, "issuer", 512)
    subject = _require_text(subject, "subject", 512)
    actor_label = _require_text(actor_label, "actor_label", 256)
    change_reference = _require_text(change_reference, "change_reference", 256)
    requested_roles = frozenset(roles)
    if not requested_roles or requested_roles - ALLOWED_ROLES:
        raise ValueError("roles must be a nonempty set of supported operator roles")

    # Serialize creation/lookup for this provider identity without requiring
    # UPDATE privileges on the immutable operator_identities table. Length
    # prefixes make the two-part key unambiguous; hash collisions only serialize
    # otherwise unrelated identities and cannot merge their database rows.
    lock_operator_identity(db, issuer, subject)
    db.execute(
        pg_insert(OperatorIdentity).values(
            operator_id=uuid4(), issuer=issuer, subject=subject, is_active=True,
        ).on_conflict_do_nothing(index_elements=["issuer", "subject"])
    )
    identity = db.scalar(
        select(OperatorIdentity).where(
            OperatorIdentity.issuer == issuer,
            OperatorIdentity.subject == subject,
        )
    )
    if identity is None or not identity.is_active or identity.revoked_at is not None:
        raise ValueError("operator identity is revoked or unavailable; create a new approved identity")

    inserted_membership = db.scalar(
        pg_insert(TenantOperatorMembership).values(
            tenant_id=tenant_id, operator_id=identity.operator_id, is_active=True,
        ).on_conflict_do_nothing(index_elements=["tenant_id", "operator_id"])
        .returning(TenantOperatorMembership.operator_id)
    )
    membership = db.scalar(
        select(TenantOperatorMembership).where(
            TenantOperatorMembership.tenant_id == tenant_id,
            TenantOperatorMembership.operator_id == identity.operator_id,
        ).with_for_update()
    )
    if membership is None or not membership.is_active or membership.revoked_at is not None:
        raise ValueError("tenant membership is revoked or unavailable; do not reactivate it")

    if inserted_membership is not None:
        db.add(OperatorAccessEvent(
            tenant_id=tenant_id,
            operator_id=identity.operator_id,
            event_type="membership_granted",
            actor_label=actor_label,
            change_reference=change_reference,
            event_metadata={"issuer": issuer, "subject": subject},
        ))

    granted: list[str] = []
    for role in sorted(requested_roles):
        inserted_role = db.scalar(
            pg_insert(TenantOperatorRoleGrant).values(
                tenant_id=tenant_id, operator_id=identity.operator_id, role=role,
            ).on_conflict_do_nothing(
                index_elements=["tenant_id", "operator_id", "role"],
                index_where=TenantOperatorRoleGrant.revoked_at.is_(None),
            ).returning(TenantOperatorRoleGrant.id)
        )
        if inserted_role is not None:
            db.add(OperatorAccessEvent(
                tenant_id=tenant_id,
                operator_id=identity.operator_id,
                event_type="role_granted",
                role=role,
                actor_label=actor_label,
                change_reference=change_reference,
                event_metadata={},
            ))
        granted.append(role)
    db.flush()
    return identity.operator_id, inserted_membership is not None, tuple(granted)


def revoke_operator_membership(
    db: Session,
    *,
    tenant_id: str,
    issuer: str,
    subject: str,
    actor_label: str,
    change_reference: str,
) -> bool:
    """Soft-revoke membership and active roles atomically; retain every row."""
    tenant_id = _set_tenant_context(db, tenant_id)
    issuer = _require_text(issuer, "issuer", 512)
    subject = _require_text(subject, "subject", 512)
    actor_label = _require_text(actor_label, "actor_label", 256)
    change_reference = _require_text(change_reference, "change_reference", 256)
    identity = db.scalar(select(OperatorIdentity).where(
        OperatorIdentity.issuer == issuer,
        OperatorIdentity.subject == subject,
    ))
    if identity is None:
        return False
    membership = db.scalar(select(TenantOperatorMembership).where(
        TenantOperatorMembership.tenant_id == tenant_id,
        TenantOperatorMembership.operator_id == identity.operator_id,
    ).with_for_update())
    if membership is None or not membership.is_active:
        return False

    now = datetime.now(timezone.utc)
    membership.is_active = False
    membership.revoked_at = now
    db.add(OperatorAccessEvent(
        tenant_id=tenant_id,
        operator_id=identity.operator_id,
        event_type="membership_revoked",
        actor_label=actor_label,
        change_reference=change_reference,
        event_metadata={},
    ))
    active_grants = db.scalars(select(TenantOperatorRoleGrant).where(
        TenantOperatorRoleGrant.tenant_id == tenant_id,
        TenantOperatorRoleGrant.operator_id == identity.operator_id,
        TenantOperatorRoleGrant.revoked_at.is_(None),
    ).with_for_update()).all()
    for grant in active_grants:
        grant.revoked_at = now
        db.add(OperatorAccessEvent(
            tenant_id=tenant_id,
            operator_id=identity.operator_id,
            event_type="role_revoked",
            role=grant.role,
            actor_label=actor_label,
            change_reference=change_reference,
            event_metadata={"revoked_with_membership": True},
        ))
    db.flush()
    return True


def revoke_operator_role(
    db: Session,
    *,
    tenant_id: str,
    issuer: str,
    subject: str,
    role: str,
    actor_label: str,
    change_reference: str,
) -> bool:
    """Append a role revocation while preserving its grant row."""
    tenant_id = _set_tenant_context(db, tenant_id)
    issuer = _require_text(issuer, "issuer", 512)
    subject = _require_text(subject, "subject", 512)
    actor_label = _require_text(actor_label, "actor_label", 256)
    change_reference = _require_text(change_reference, "change_reference", 256)
    if role not in ALLOWED_ROLES:
        raise ValueError("unsupported operator role")
    identity = db.scalar(select(OperatorIdentity).where(
        OperatorIdentity.issuer == issuer,
        OperatorIdentity.subject == subject,
    ))
    if identity is None:
        return False
    membership = db.scalar(select(TenantOperatorMembership).where(
        TenantOperatorMembership.tenant_id == tenant_id,
        TenantOperatorMembership.operator_id == identity.operator_id,
        TenantOperatorMembership.is_active.is_(True),
    ).with_for_update())
    if membership is None:
        return False
    grant = db.scalar(select(TenantOperatorRoleGrant).where(
        TenantOperatorRoleGrant.tenant_id == tenant_id,
        TenantOperatorRoleGrant.operator_id == identity.operator_id,
        TenantOperatorRoleGrant.role == role,
        TenantOperatorRoleGrant.revoked_at.is_(None),
    ).with_for_update())
    if grant is None:
        return False
    grant.revoked_at = datetime.now(timezone.utc)
    db.add(OperatorAccessEvent(
        tenant_id=tenant_id,
        operator_id=identity.operator_id,
        event_type="role_revoked",
        role=role,
        actor_label=actor_label,
        change_reference=change_reference,
        event_metadata={},
    ))
    db.flush()
    return True
