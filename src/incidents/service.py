"""Transactional incident creation and versioned commands."""

import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.db.models import (
    FindingCase, Incident, IncidentCaseLink, IncidentEvent,
    TenantOperatorMembership, TenantOperatorRoleGrant,
)
from src.operators.access import OperatorContext


class IncidentNotFound(Exception):
    pass


class IncidentConflict(Exception):
    pass


class IncidentPolicyUnavailable(Exception):
    pass


def _fingerprint(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _event(
    *, context: OperatorContext, incident_id: int, event_type: str, command_key: str,
    fingerprint: str, before: int, after: int, prior_status: str | None,
    new_status: str | None, metadata: dict | None = None,
) -> IncidentEvent:
    return IncidentEvent(
        tenant_id=context.tenant_id,
        incident_id=incident_id,
        actor_type="human",
        actor_operator_id=context.operator_id,
        event_type=event_type,
        command_key=command_key,
        request_fingerprint=fingerprint,
        version_before=before,
        version_after=after,
        prior_status=prior_status,
        new_status=new_status,
        event_metadata=metadata or {},
    )


def create_incident(
    db: Session, *, context: OperatorContext, case_id: int, idempotency_key: str,
) -> tuple[Incident, bool]:
    idempotency_key = idempotency_key.strip()
    if not idempotency_key or len(idempotency_key) > 128:
        raise ValueError("Idempotency-Key must contain 1 to 128 characters")
    fingerprint = _fingerprint({"tenant_id": context.tenant_id, "case_id": case_id})
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"incident-create:{context.tenant_id}:{idempotency_key}"},
    )
    existing = db.scalar(select(Incident).where(
        Incident.tenant_id == context.tenant_id,
        Incident.create_idempotency_key == idempotency_key,
    ))
    if existing is not None:
        if existing.create_fingerprint != fingerprint:
            raise IncidentConflict("Idempotency-Key was already used with different content")
        return existing, False

    # Serialize competing incident creation for a case without requiring UPDATE
    # privilege on the finding projection table merely to take a row lock.
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"incident-case:{context.tenant_id}:{case_id}"},
    )
    finding_case = db.scalar(select(FindingCase).where(
        FindingCase.tenant_id == context.tenant_id,
        FindingCase.id == case_id,
    ))
    if finding_case is None:
        raise IncidentNotFound("Finding case not found")
    incident = Incident(
        tenant_id=context.tenant_id,
        status="open",
        created_by_operator_id=context.operator_id,
        create_idempotency_key=idempotency_key,
        create_fingerprint=fingerprint,
        version=1,
    )
    db.add(incident)
    try:
        db.flush()
        db.add(IncidentCaseLink(
            tenant_id=context.tenant_id, incident_id=incident.id, case_id=case_id,
        ))
        db.add(_event(
            context=context,
            incident_id=incident.id,
            event_type="created",
            command_key=f"create:{idempotency_key}",
            fingerprint=fingerprint,
            before=0,
            after=1,
            prior_status=None,
            new_status="open",
            metadata={"case_id": case_id},
        ))
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise IncidentConflict("Incident creation conflicted with another active case link") from exc
    return incident, True


def transition_incident(
    db: Session, *, context: OperatorContext, incident_id: int, expected_version: int,
    action: str, command_key: str,
) -> tuple[Incident, bool]:
    allowed = {"acknowledge": ("open", "acknowledged"), "investigate": (("open", "acknowledged"), "investigating")}
    if action not in allowed:
        if action in {"resolve", "close", "reopen"}:
            raise IncidentPolicyUnavailable("Resolution and closure reason taxonomies are not approved")
        raise ValueError("unsupported incident action")
    prior_statuses, new_status = allowed[action]
    if isinstance(prior_statuses, str):
        prior_statuses = (prior_statuses,)
    if not command_key or len(command_key) > 128:
        raise ValueError("Idempotency-Key must contain 1 to 128 characters")
    fingerprint = _fingerprint({
        "tenant_id": context.tenant_id, "incident_id": incident_id,
        "expected_version": expected_version, "action": action,
    })
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"incident-command:{context.tenant_id}:{incident_id}:{command_key}"},
    )
    previous_event = db.scalar(select(IncidentEvent).where(
        IncidentEvent.tenant_id == context.tenant_id,
        IncidentEvent.incident_id == incident_id,
        IncidentEvent.command_key == command_key,
    ))
    if previous_event is not None:
        if previous_event.request_fingerprint != fingerprint:
            raise IncidentConflict("Idempotency-Key was already used with different content")
        incident = db.scalar(select(Incident).where(
            Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
        ))
        if incident is None:
            raise IncidentNotFound("Incident not found")
        return incident, False

    current = db.scalar(select(Incident).where(
        Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
    ).with_for_update())
    if current is None:
        raise IncidentNotFound("Incident not found")
    if current.version != expected_version:
        raise IncidentConflict("Incident version is stale")
    if current.status not in prior_statuses:
        raise IncidentConflict(f"Cannot {action} an incident in status {current.status}")

    now = datetime.now(timezone.utc)
    values = {"status": new_status, "version": current.version + 1, "updated_at": now}
    if action == "acknowledge" and current.first_acknowledged_at is None:
        values["first_acknowledged_at"] = now
    if action == "investigate" and current.first_investigated_at is None:
        values["first_investigated_at"] = now
    updated = db.execute(
        update(Incident)
        .where(
            Incident.tenant_id == context.tenant_id,
            Incident.id == incident_id,
            Incident.version == expected_version,
            Incident.status.in_(prior_statuses),
        )
        .values(**values)
        .returning(Incident.id)
    ).scalar_one_or_none()
    if updated is None:
        raise IncidentConflict("Incident version or status changed concurrently")
    db.add(_event(
        context=context, incident_id=incident_id, event_type=new_status,
        command_key=command_key, fingerprint=fingerprint, before=expected_version,
        after=expected_version + 1, prior_status=current.status, new_status=new_status,
    ))
    db.flush()
    refreshed = db.scalar(select(Incident).where(
        Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
    ))
    return refreshed, True


def update_case_link(
    db: Session, *, context: OperatorContext, incident_id: int, case_id: int,
    expected_version: int, command_key: str, unlink: bool = False,
) -> Incident:
    action = "case_unlinked" if unlink else "case_linked"
    fingerprint = _fingerprint({
        "tenant_id": context.tenant_id, "incident_id": incident_id,
        "case_id": case_id, "expected_version": expected_version, "action": action,
    })
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"incident-command:{context.tenant_id}:{incident_id}:{command_key}"},
    )
    previous_event = db.scalar(select(IncidentEvent).where(
        IncidentEvent.tenant_id == context.tenant_id,
        IncidentEvent.incident_id == incident_id,
        IncidentEvent.command_key == command_key,
    ))
    if previous_event is not None:
        if previous_event.request_fingerprint != fingerprint:
            raise IncidentConflict("Idempotency-Key was already used with different content")
        existing = db.scalar(select(Incident).where(
            Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
        ))
        if existing is None:
            raise IncidentNotFound("Incident not found")
        return existing

    incident = db.scalar(select(Incident).where(
        Incident.tenant_id == context.tenant_id,
        Incident.id == incident_id,
    ).with_for_update())
    if incident is None:
        raise IncidentNotFound("Incident not found")
    if incident.version != expected_version:
        raise IncidentConflict("Incident version is stale")
    if incident.status == "closed":
        raise IncidentConflict("Closed incidents cannot change case links")

    case = db.scalar(select(FindingCase.id).where(
        FindingCase.tenant_id == context.tenant_id,
        FindingCase.id == case_id,
    ))
    if case is None:
        raise IncidentNotFound("Finding case not found")
    link = db.scalar(select(IncidentCaseLink).where(
        IncidentCaseLink.tenant_id == context.tenant_id,
        IncidentCaseLink.incident_id == incident_id,
        IncidentCaseLink.case_id == case_id,
        IncidentCaseLink.unlinked_at.is_(None),
    ).with_for_update())
    if unlink:
        if link is None:
            raise IncidentNotFound("Active incident case link not found")
        # Query an aggregate separately so the final active case cannot disappear.
        from sqlalchemy import func
        active_count = db.scalar(select(func.count()).select_from(IncidentCaseLink).where(
            IncidentCaseLink.tenant_id == context.tenant_id,
            IncidentCaseLink.incident_id == incident_id,
            IncidentCaseLink.unlinked_at.is_(None),
        ))
        if active_count <= 1:
            raise IncidentConflict("An incident must retain at least one active finding case")
        link.unlinked_at = datetime.now(timezone.utc)
    else:
        if link is not None:
            raise IncidentConflict("Finding case is already linked to this incident")
        db.add(IncidentCaseLink(
            tenant_id=context.tenant_id, incident_id=incident_id, case_id=case_id,
        ))

    old_status = incident.status
    before = incident.version
    incident.version += 1
    incident.updated_at = datetime.now(timezone.utc)
    db.add(_event(
        context=context, incident_id=incident_id, event_type=action,
        command_key=command_key, fingerprint=fingerprint, before=before,
        after=before + 1, prior_status=old_status, new_status=old_status,
        metadata={"case_id": case_id},
    ))
    db.flush()
    return incident


def assign_incident(
    db: Session, *, context: OperatorContext, incident_id: int, expected_version: int,
    command_key: str, assignee_operator_id,
) -> Incident:
    if assignee_operator_id is None:
        raise IncidentPolicyUnavailable("Unassignment is disabled until its reason taxonomy is approved")
    try:
        assignee_operator_id = UUID(str(assignee_operator_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError("assignee_operator_id must be a UUID") from exc
    fingerprint = _fingerprint({
        "tenant_id": context.tenant_id, "incident_id": incident_id,
        "assignee_operator_id": str(assignee_operator_id),
        "expected_version": expected_version, "action": "assigned",
    })
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"incident-command:{context.tenant_id}:{incident_id}:{command_key}"},
    )
    previous_event = db.scalar(select(IncidentEvent).where(
        IncidentEvent.tenant_id == context.tenant_id,
        IncidentEvent.incident_id == incident_id,
        IncidentEvent.command_key == command_key,
    ))
    if previous_event is not None:
        if previous_event.request_fingerprint != fingerprint:
            raise IncidentConflict("Idempotency-Key was already used with different content")
        incident = db.scalar(select(Incident).where(
            Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
        ))
        if incident is None:
            raise IncidentNotFound("Incident not found")
        return incident

    target = db.scalar(select(TenantOperatorMembership).where(
        TenantOperatorMembership.tenant_id == context.tenant_id,
        TenantOperatorMembership.operator_id == assignee_operator_id,
        TenantOperatorMembership.is_active.is_(True),
        TenantOperatorMembership.revoked_at.is_(None),
    ))
    if target is None:
        raise IncidentNotFound("Active tenant operator not found")
    allowed_roles = db.scalars(select(TenantOperatorRoleGrant.role).where(
        TenantOperatorRoleGrant.tenant_id == context.tenant_id,
        TenantOperatorRoleGrant.operator_id == assignee_operator_id,
        TenantOperatorRoleGrant.revoked_at.is_(None),
        TenantOperatorRoleGrant.role.in_(("responder", "manager")),
    )).all()
    if not allowed_roles:
        raise IncidentConflict("Assignee must have an explicit responder or manager role")
    incident = db.scalar(select(Incident).where(
        Incident.tenant_id == context.tenant_id,
        Incident.id == incident_id,
    ).with_for_update())
    if incident is None:
        raise IncidentNotFound("Incident not found")
    if incident.version != expected_version:
        raise IncidentConflict("Incident version is stale")
    if incident.status == "closed":
        raise IncidentConflict("Closed incidents cannot be assigned")
    if incident.assignee_operator_id == assignee_operator_id:
        raise IncidentConflict("Incident is already assigned to this operator")
    prior_status = incident.status
    before = incident.version
    incident.assignee_operator_id = assignee_operator_id
    incident.version += 1
    incident.updated_at = datetime.now(timezone.utc)
    db.add(_event(
        context=context, incident_id=incident_id, event_type="assigned",
        command_key=command_key, fingerprint=fingerprint, before=before,
        after=before + 1, prior_status=prior_status, new_status=prior_status,
        metadata={"assignee_operator_id": str(assignee_operator_id)},
    ))
    db.flush()
    return incident


def set_incident_priority(*_args, **_kwargs):
    """Priority writes stay disabled until the code taxonomy is approved."""
    raise IncidentPolicyUnavailable("Incident priority taxonomy is not approved")


def add_incident_note(*_args, **_kwargs):
    """Notes stay disabled until retention, redaction and size rules are approved."""
    raise IncidentPolicyUnavailable("Incident note policy is not approved")
