"""Tenant-scoped, transaction-bound registry operations for versioned policies."""

from datetime import datetime, timezone

from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from src.db.models import PolicyIdentity, PolicyVersion
from src.schemas.policies import PolicyDefinition, PolicyDraft, PolicyStatus


class PolicyRegistryError(ValueError):
    """Base error for invalid policy lifecycle operations."""


class PolicyNotFoundError(PolicyRegistryError):
    pass


class PolicyStateError(PolicyRegistryError):
    pass


class PolicyOwnerMismatchError(PolicyRegistryError):
    pass


def _normalize_identifier(value: str, field: str) -> str:
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{field} is required")
    return normalized


def _lock_policy_identity(db: Session, tenant_id: str, policy_id: str) -> None:
    """Serialize lifecycle operations without requiring UPDATE on identities.

    Length framing avoids ambiguous concatenations. Hash collisions only add
    serialization; they never determine policy identity or authorization.
    """
    key = f"policy-registry:{len(tenant_id)}:{tenant_id}:{len(policy_id)}:{policy_id}"
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": key},
    )


def _definition(row: PolicyVersion) -> PolicyDefinition:
    return PolicyDefinition(
        policy_id=row.policy_id,
        version=row.version,
        name=row.name,
        description=row.description,
        category=row.category,
        severity=row.severity,
        rule_key=row.rule_key,
        required_facts=tuple(row.required_facts),
        conditions=row.conditions,
        status=row.status,
        owner_id=row.owner_id,
        approved_by=row.approved_by,
        approved_at=row.approved_at,
        approval_reference=row.approval_reference,
        effective_at=row.effective_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def create_policy_draft(
    db: Session,
    *,
    tenant_id: str,
    owner_id: str,
    draft: PolicyDraft,
) -> PolicyDefinition:
    """Create the next draft version; caller owns commit/rollback for atomicity."""
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    owner_id = _normalize_identifier(owner_id, "owner_id")
    policy_id = _normalize_identifier(draft.policy_id, "policy_id")

    _lock_policy_identity(db, tenant_id, policy_id)

    db.execute(
        pg_insert(PolicyIdentity)
        .values(tenant_id=tenant_id, policy_id=policy_id, owner_id=owner_id)
        .on_conflict_do_nothing(index_elements=["tenant_id", "policy_id"])
    )
    identity = db.scalar(
        select(PolicyIdentity)
        .where(PolicyIdentity.tenant_id == tenant_id, PolicyIdentity.policy_id == policy_id)
    )
    if identity is None:
        raise PolicyRegistryError("policy identity could not be created")
    if identity.owner_id != owner_id:
        raise PolicyOwnerMismatchError("policy identity belongs to a different owner")

    version = db.scalar(
        select(func.coalesce(func.max(PolicyVersion.version), 0) + 1).where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.policy_id == policy_id,
        )
    )
    row = PolicyVersion(
        tenant_id=tenant_id,
        policy_id=policy_id,
        version=version,
        name=draft.name,
        description=draft.description,
        category=draft.category.value,
        severity=draft.severity.value,
        rule_key=draft.rule_key.value,
        required_facts=[fact.value for fact in draft.required_facts],
        conditions=draft.conditions.model_dump(mode="json"),
        status=PolicyStatus.DRAFT.value,
        owner_id=owner_id,
    )
    db.add(row)
    db.flush()
    return _definition(row)


def activate_policy_version(
    db: Session,
    *,
    tenant_id: str,
    policy_id: str,
    version: int,
    approved_by: str,
    approval_reference: str,
    approved_at: datetime,
    effective_at: datetime | None = None,
) -> PolicyDefinition:
    """Activate a draft only with explicit approval and retire its previous version."""
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    policy_id = _normalize_identifier(policy_id, "policy_id")
    approved_by = approved_by.strip()
    approval_reference = approval_reference.strip()
    if not approved_by or not approval_reference:
        raise ValueError("approved_by and approval_reference are required")
    if approved_at.tzinfo is None or approved_at.utcoffset() is None:
        raise ValueError("approved_at must include a timezone")
    approved_at = approved_at.astimezone(timezone.utc)
    now = datetime.now(timezone.utc)
    effective_at = effective_at or now
    if effective_at.tzinfo is None or effective_at.utcoffset() is None:
        raise ValueError("effective_at must include a timezone")
    effective_at = effective_at.astimezone(timezone.utc)
    if approved_at > now or effective_at > now or effective_at < approved_at:
        raise ValueError("approval and effective timestamps must be valid for an immediate activation")

    _lock_policy_identity(db, tenant_id, policy_id)
    identity = db.scalar(
        select(PolicyIdentity)
        .where(PolicyIdentity.tenant_id == tenant_id, PolicyIdentity.policy_id == policy_id)
    )
    if identity is None:
        raise PolicyNotFoundError("policy identity was not found for this tenant")
    row = db.scalar(
        select(PolicyVersion)
        .where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.policy_id == policy_id,
            PolicyVersion.version == version,
        )
        .with_for_update()
    )
    if row is None:
        raise PolicyNotFoundError("policy version was not found for this tenant")
    if row.status != PolicyStatus.DRAFT.value:
        raise PolicyStateError("only a draft policy version can be activated; create a new version")
    if not row.owner_id:
        raise PolicyStateError("a policy owner is required before activation")

    db.execute(
        update(PolicyVersion)
        .where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.policy_id == policy_id,
            PolicyVersion.status == PolicyStatus.ACTIVE.value,
        )
        .values(status=PolicyStatus.RETIRED.value, updated_at=now),
        execution_options={"synchronize_session": False},
    )
    row.status = PolicyStatus.ACTIVE.value
    row.approved_by = approved_by
    row.approved_at = approved_at
    row.approval_reference = approval_reference
    row.effective_at = effective_at
    row.updated_at = now
    db.flush()
    return _definition(row)


def retire_policy_version(
    db: Session, *, tenant_id: str, policy_id: str, version: int
) -> PolicyDefinition:
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    policy_id = _normalize_identifier(policy_id, "policy_id")
    _lock_policy_identity(db, tenant_id, policy_id)
    row = db.scalar(
        select(PolicyVersion)
        .where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.policy_id == policy_id,
            PolicyVersion.version == version,
        )
        .with_for_update()
    )
    if row is None:
        raise PolicyNotFoundError("policy version was not found for this tenant")
    if row.status != PolicyStatus.ACTIVE.value:
        raise PolicyStateError("only an active policy version can be retired")
    row.status = PolicyStatus.RETIRED.value
    row.updated_at = datetime.now(timezone.utc)
    db.flush()
    return _definition(row)


def get_effective_policy(db: Session, *, tenant_id: str, policy_id: str) -> PolicyDefinition | None:
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    policy_id = _normalize_identifier(policy_id, "policy_id")
    row = db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.policy_id == policy_id,
            PolicyVersion.status == PolicyStatus.ACTIVE.value,
        )
    )
    return _definition(row) if row else None


def get_policy_version(
    db: Session, *, tenant_id: str, policy_id: str, version: int
) -> PolicyDefinition | None:
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    policy_id = _normalize_identifier(policy_id, "policy_id")
    row = db.scalar(
        select(PolicyVersion).where(
            PolicyVersion.tenant_id == tenant_id,
            PolicyVersion.policy_id == policy_id,
            PolicyVersion.version == version,
        )
    )
    return _definition(row) if row else None


def list_policy_versions(db: Session, *, tenant_id: str, policy_id: str) -> tuple[PolicyDefinition, ...]:
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    policy_id = _normalize_identifier(policy_id, "policy_id")
    rows = db.scalars(
        select(PolicyVersion)
        .where(PolicyVersion.tenant_id == tenant_id, PolicyVersion.policy_id == policy_id)
        .order_by(PolicyVersion.version)
    ).all()
    return tuple(_definition(row) for row in rows)
