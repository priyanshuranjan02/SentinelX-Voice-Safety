"""Tenant-scoped lookup plus pure deterministic evaluation orchestration."""

from sqlalchemy.orm import Session

from src.policies.evaluator import evaluate_policy
from src.policies.registry import (
    PolicyNotFoundError,
    _normalize_identifier,
    get_effective_policy,
    get_policy_version,
)
from src.schemas.policies import EvaluationRequest, EvaluationResult


def evaluate_active_policy(
    db: Session,
    *,
    tenant_id: str,
    policy_id: str,
    request: EvaluationRequest,
) -> EvaluationResult:
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    policy_id = _normalize_identifier(policy_id, "policy_id")
    if request.tenant_id != tenant_id:
        raise ValueError("evaluation tenant must match the requested policy tenant")
    policy = get_effective_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    if policy is None:
        raise PolicyNotFoundError("no active policy version exists for this tenant and policy ID")
    return evaluate_policy(policy, request)


def evaluate_historical_policy(
    db: Session,
    *,
    tenant_id: str,
    policy_id: str,
    version: int,
    request: EvaluationRequest,
) -> EvaluationResult:
    tenant_id = _normalize_identifier(tenant_id, "tenant_id")
    policy_id = _normalize_identifier(policy_id, "policy_id")
    if request.tenant_id != tenant_id:
        raise ValueError("evaluation tenant must match the requested policy tenant")
    policy = get_policy_version(
        db,
        tenant_id=tenant_id,
        policy_id=policy_id,
        version=version,
    )
    if policy is None:
        raise PolicyNotFoundError("policy version was not found for this tenant")
    return evaluate_policy(policy, request)
