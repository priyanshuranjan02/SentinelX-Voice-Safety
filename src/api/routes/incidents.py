"""Authenticated, tenant-scoped incident API."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.db.models import (
    FindingCase, Incident, IncidentCaseLink, IncidentEvent, RiskScoreSnapshot,
)
from src.db.session import get_db
from src.incidents.service import (
    IncidentConflict,
    IncidentNotFound,
    IncidentPolicyUnavailable,
    assign_incident,
    create_incident,
    transition_incident,
    update_case_link,
)
from src.operators.access import OperatorContext
from src.operators.dependencies import require_operator_roles
from src.schemas.incidents import (
    IncidentAssignmentCommand,
    IncidentCaseCommand,
    IncidentCommand,
    IncidentCreate,
    IncidentEventRead,
    IncidentPriorityCommand,
    IncidentRead,
)

router = APIRouter(prefix="/incidents", tags=["incidents"])
READ_ROLES = ("viewer", "responder", "manager")


def _translate_error(exc: Exception) -> HTTPException:
    if isinstance(exc, IncidentNotFound):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, IncidentConflict):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, IncidentPolicyUnavailable):
        return HTTPException(status_code=503, detail=str(exc))
    return HTTPException(status_code=422, detail=str(exc))


def _commit_keep_projection(db: Session) -> None:
    # RLS tenant scope uses transaction-local settings. Keep the already-loaded
    # response projection in memory so post-commit serialization does not issue a
    # tenant-less refresh query after SET LOCAL has been cleared.
    db.expire_on_commit = False
    db.commit()


@router.get("", response_model=list[IncidentRead])
def list_incidents(
    limit: int = Query(default=50, ge=1, le=200),
    context: OperatorContext = Depends(require_operator_roles(*READ_ROLES)),
    db: Session = Depends(get_db),
):
    return db.scalars(
        select(Incident).where(Incident.tenant_id == context.tenant_id)
        .order_by(Incident.updated_at.desc(), Incident.id.desc()).limit(limit)
    ).all()


@router.get("/metrics")
def incident_metrics(
    window_start: datetime,
    window_end: datetime,
    context: OperatorContext = Depends(require_operator_roles(*READ_ROLES)),
    db: Session = Depends(get_db),
):
    if (
        window_start.tzinfo is None or window_start.utcoffset() is None
        or window_end.tzinfo is None or window_end.utcoffset() is None
    ):
        raise HTTPException(status_code=422, detail="Metrics window timestamps must include a timezone")
    start = window_start.astimezone(timezone.utc)
    end = window_end.astimezone(timezone.utc)
    if end <= start:
        raise HTTPException(status_code=422, detail="window_end must be later than window_start")

    window = (
        Incident.tenant_id == context.tenant_id,
        Incident.created_at >= start,
        Incident.created_at < end,
    )
    by_status = dict(db.execute(
        select(Incident.status, func.count()).where(*window).group_by(Incident.status)
    ).all())
    by_priority = dict(db.execute(
        select(Incident.priority, func.count()).where(*window).group_by(Incident.priority)
    ).all())
    timing = db.execute(select(
        func.avg(func.extract("epoch", Incident.first_acknowledged_at - Incident.created_at)),
        func.avg(func.extract("epoch", Incident.first_investigated_at - Incident.created_at)),
        func.avg(func.extract("epoch", Incident.current_resolved_at - Incident.created_at)),
    ).where(*window)).one()
    unassigned_age = db.execute(select(
        func.count(),
        func.avg(func.extract("epoch", end - Incident.created_at)),
    ).where(
        *window,
        Incident.status != "closed",
        Incident.assignee_operator_id.is_(None),
    )).one()
    by_finding_type = dict(db.execute(
        select(FindingCase.finding_type, func.count(func.distinct(Incident.id)))
        .join(IncidentCaseLink, (IncidentCaseLink.tenant_id == Incident.tenant_id)
              & (IncidentCaseLink.incident_id == Incident.id))
        .join(FindingCase, (FindingCase.tenant_id == IncidentCaseLink.tenant_id)
              & (FindingCase.id == IncidentCaseLink.case_id))
        .where(*window)
        .group_by(FindingCase.finding_type)
    ).all())
    ranked_case_scores = select(
        RiskScoreSnapshot.tenant_id.label("tenant_id"),
        RiskScoreSnapshot.case_id.label("case_id"),
        RiskScoreSnapshot.model_scope.label("model_scope"),
        RiskScoreSnapshot.model_scope_id.label("model_scope_id"),
        RiskScoreSnapshot.model_id.label("model_id"),
        RiskScoreSnapshot.model_version.label("model_version"),
        RiskScoreSnapshot.review_required.label("review_required"),
        RiskScoreSnapshot.requires_integrity_review.label("requires_integrity_review"),
        func.row_number().over(
            partition_by=(
                RiskScoreSnapshot.tenant_id, RiskScoreSnapshot.case_id,
                RiskScoreSnapshot.model_scope, RiskScoreSnapshot.model_scope_id,
                RiskScoreSnapshot.model_id, RiskScoreSnapshot.model_version,
            ),
            order_by=(RiskScoreSnapshot.created_at.desc(), RiskScoreSnapshot.id.desc()),
        ).label("row_number"),
    ).where(
        RiskScoreSnapshot.tenant_id == context.tenant_id,
        RiskScoreSnapshot.case_id.is_not(None),
        RiskScoreSnapshot.created_at <= end,
    ).subquery()
    integrity_review = db.execute(select(
        ranked_case_scores.c.model_scope,
        ranked_case_scores.c.model_scope_id,
        ranked_case_scores.c.model_id,
        ranked_case_scores.c.model_version,
        func.count().filter(ranked_case_scores.c.review_required.is_(True)),
        func.count().filter(ranked_case_scores.c.requires_integrity_review.is_(True)),
    ).where(
        ranked_case_scores.c.row_number == 1,
    ).group_by(
        ranked_case_scores.c.model_scope,
        ranked_case_scores.c.model_scope_id,
        ranked_case_scores.c.model_id,
        ranked_case_scores.c.model_version,
    )).all()
    return {
        "window_start": start,
        "window_end": end,
        "window_basis": "incident_created_at_utc",
        "incident_count_by_status": by_status,
        "incident_count_by_priority": {"unassigned": by_priority.get(None, 0)},
        "incident_count_by_finding_type": by_finding_type,
        "average_seconds_to_first_acknowledgement": timing[0],
        "average_seconds_to_first_investigation": timing[1],
        "average_seconds_to_resolution": timing[2],
        "unassigned_nonclosed_count": unassigned_age[0],
        "average_unassigned_age_seconds_at_window_end": unassigned_age[1],
        "case_review_backlog_by_model": [
            {
                "model_scope": row[0], "model_scope_id": row[1],
                "model_id": row[2], "model_version": row[3],
                "review_required_cases": row[4],
                "integrity_review_cases": row[5],
            }
            for row in integrity_review
        ],
        "reopen_rate": None,
        "reopen_rate_reason": "reopen history is not enabled while closure reason policy is unset",
    }


@router.get("/{incident_id}", response_model=IncidentRead)
def get_incident(
    incident_id: int,
    context: OperatorContext = Depends(require_operator_roles(*READ_ROLES)),
    db: Session = Depends(get_db),
):
    incident = db.scalar(select(Incident).where(
        Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
    ))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get("/{incident_id}/events", response_model=list[IncidentEventRead])
def list_incident_events(
    incident_id: int,
    limit: int = Query(default=100, ge=1, le=500),
    context: OperatorContext = Depends(require_operator_roles(*READ_ROLES)),
    db: Session = Depends(get_db),
):
    exists = db.scalar(select(Incident.id).where(
        Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
    ))
    if exists is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return db.scalars(select(IncidentEvent).where(
        IncidentEvent.tenant_id == context.tenant_id,
        IncidentEvent.incident_id == incident_id,
    ).order_by(IncidentEvent.id).limit(limit)).all()


@router.get("/{incident_id}/cases")
def list_incident_cases(
    incident_id: int,
    context: OperatorContext = Depends(require_operator_roles(*READ_ROLES)),
    db: Session = Depends(get_db),
):
    exists = db.scalar(select(Incident.id).where(
        Incident.tenant_id == context.tenant_id, Incident.id == incident_id,
    ))
    if exists is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return db.execute(select(
        IncidentCaseLink.case_id, IncidentCaseLink.linked_at, IncidentCaseLink.unlinked_at,
    ).where(
        IncidentCaseLink.tenant_id == context.tenant_id,
        IncidentCaseLink.incident_id == incident_id,
    ).order_by(IncidentCaseLink.id)).mappings().all()


@router.post("", response_model=IncidentRead, status_code=status.HTTP_201_CREATED)
def create_incident_route(
    payload: IncidentCreate,
    idempotency_key: str = Header(alias="Idempotency-Key"),
    context: OperatorContext = Depends(require_operator_roles("manager")),
    db: Session = Depends(get_db),
):
    try:
        incident, created = create_incident(
            db, context=context, case_id=payload.case_id, idempotency_key=idempotency_key,
        )
        _commit_keep_projection(db)
    except (IncidentNotFound, IncidentConflict, IncidentPolicyUnavailable, ValueError) as exc:
        db.rollback()
        raise _translate_error(exc) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Incident conflicts with existing case ownership") from exc
    if not created:
        return incident
    return incident


@router.post("/{incident_id}/cases", response_model=IncidentRead)
def link_incident_case(
    incident_id: int,
    payload: IncidentCaseCommand,
    idempotency_key: str = Header(alias="Idempotency-Key"),
    context: OperatorContext = Depends(require_operator_roles("manager")),
    db: Session = Depends(get_db),
):
    return _link_command(incident_id, payload, idempotency_key, context, db, unlink=False)


@router.post("/{incident_id}/cases/unlink", response_model=IncidentRead)
def unlink_incident_case(
    incident_id: int,
    payload: IncidentCaseCommand,
    idempotency_key: str = Header(alias="Idempotency-Key"),
    context: OperatorContext = Depends(require_operator_roles("manager")),
    db: Session = Depends(get_db),
):
    return _link_command(incident_id, payload, idempotency_key, context, db, unlink=True)


def _link_command(incident_id, payload, idempotency_key, context, db, *, unlink):
    try:
        incident = update_case_link(
            db, context=context, incident_id=incident_id, case_id=payload.case_id,
            expected_version=payload.expected_version, command_key=idempotency_key, unlink=unlink,
        )
        _commit_keep_projection(db)
        return incident
    except (IncidentNotFound, IncidentConflict, ValueError) as exc:
        db.rollback()
        raise _translate_error(exc) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Case is already actively linked to an incident") from exc


@router.put("/{incident_id}/assignee", response_model=IncidentRead)
def set_assignee(
    incident_id: int,
    payload: IncidentAssignmentCommand,
    idempotency_key: str = Header(alias="Idempotency-Key"),
    context: OperatorContext = Depends(require_operator_roles("responder", "manager")),
    db: Session = Depends(get_db),
):
    try:
        incident = assign_incident(
            db, context=context, incident_id=incident_id,
            expected_version=payload.expected_version,
            command_key=idempotency_key,
            assignee_operator_id=payload.assignee_operator_id,
        )
        _commit_keep_projection(db)
        return incident
    except (IncidentNotFound, IncidentConflict, IncidentPolicyUnavailable, ValueError) as exc:
        db.rollback()
        raise _translate_error(exc) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Assignment conflicts with concurrent work") from exc


@router.put("/{incident_id}/priority", response_model=IncidentRead)
def set_priority(
    incident_id: int,
    payload: IncidentPriorityCommand,
    idempotency_key: str = Header(alias="Idempotency-Key"),
    context: OperatorContext = Depends(require_operator_roles("manager")),
    _db: Session = Depends(get_db),
):
    # The schema accepts an opaque candidate code for forward-compatible clients,
    # but no code is persisted until Product/Operations approves the taxonomy.
    raise HTTPException(status_code=503, detail="Incident priority taxonomy is not approved")


@router.post("/{incident_id}/actions/{action}", response_model=IncidentRead)
def incident_action(
    incident_id: int,
    action: str,
    payload: IncidentCommand,
    idempotency_key: str = Header(alias="Idempotency-Key"),
    context: OperatorContext = Depends(require_operator_roles("responder", "manager")),
    db: Session = Depends(get_db),
):
    try:
        incident, _created = transition_incident(
            db, context=context, incident_id=incident_id,
            expected_version=payload.expected_version, action=action,
            command_key=idempotency_key,
        )
        _commit_keep_projection(db)
        return incident
    except (IncidentNotFound, IncidentConflict, IncidentPolicyUnavailable, ValueError) as exc:
        db.rollback()
        raise _translate_error(exc) from exc
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Incident command conflicts with concurrent work") from exc
