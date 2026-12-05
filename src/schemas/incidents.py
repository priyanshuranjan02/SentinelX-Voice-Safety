"""Incident API schemas; policy-dependent fields remain intentionally unavailable."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class IncidentCreate(BaseModel):
    case_id: int = Field(gt=0)


class IncidentCommand(BaseModel):
    expected_version: int = Field(ge=1)


class IncidentCaseCommand(IncidentCommand):
    case_id: int = Field(gt=0)


class IncidentAssignmentCommand(IncidentCommand):
    assignee_operator_id: UUID


class IncidentPriorityCommand(IncidentCommand):
    priority_code: str = Field(min_length=1, max_length=64)


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: str
    status: str
    priority: str | None
    assignee_operator_id: str | None
    created_by_operator_id: str
    version: int
    first_acknowledged_at: datetime | None
    first_investigated_at: datetime | None
    current_resolved_at: datetime | None
    closed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class IncidentEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    event_type: str
    actor_type: str
    actor_operator_id: str | None
    actor_service_id: str | None
    version_before: int
    version_after: int
    prior_status: str | None
    new_status: str | None
    created_at: datetime
