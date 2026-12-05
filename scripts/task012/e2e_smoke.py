"""Exercise API -> PostgreSQL outbox -> Redis -> consumer -> facts -> replay."""

from __future__ import annotations

import json
import os
import platform
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from scripts.task012.common import (
    Session, close_clients, database_snapshot, event_payload, post_json,
    redis_client, wait_for,
)
from src.db.models import (
    ConversationEvaluationReplay, ConversationEvaluationReplayFact,
    EvaluationRun, OutboxRecord, ProcessingReceipt, StructuredFactRecord, VoiceEvent,
)
from src.facts.credentials import issue_producer_credential
from src.policies.registry import activate_policy_version, create_policy_draft
from src.policies.replay import replay_conversation_policy
from src.policies.templates import policy_templates
from src.schemas.events import make_evidence_reference


def main() -> None:
    prefix = f"t012{uuid.uuid4().hex[:10]}"
    tenant, conversation, agent = f"{prefix}-tenant", f"{prefix}-conversation", "task012-agent"
    policy_id = f"{prefix}-policy"
    event_ids = [f"{prefix}-event-{sequence}" for sequence in (1, 2)]
    first_time = datetime.now(timezone.utc) - timedelta(seconds=5)
    texts = ["identity verification completed", "sensitive payment action executed"]
    events = [
        event_payload(event_ids[i], tenant, conversation, i + 1, texts[i], first_time + timedelta(seconds=i))
        for i in range(2)
    ]
    pepper = bytes.fromhex(os.environ.get(
        "TASK012_CREDENTIAL_PEPPER",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ))

    with Session.begin() as db:
        draft = create_policy_draft(
            db, tenant_id=tenant, owner_id="task012-operator",
            draft=policy_templates()[0].model_copy(update={"policy_id": policy_id}),
        )
        activate_policy_version(
            db, tenant_id=tenant, policy_id=policy_id, version=draft.version,
            approved_by="task012-reviewer", approval_reference=f"{prefix}-approval",
            approved_at=datetime.now(timezone.utc),
        )

    for event in events:
        status, body, _latency = post_json("/api/v1/events", event)
        assert status == 202 and body["status"] == "accepted", (status, body)

    wait_for(
        lambda: _events_consumed(event_ids), timeout=45, description="outbox publication and consumer receipts"
    )
    with Session() as db:
        event_rows = db.scalars(select(VoiceEvent).where(VoiceEvent.event_id.in_(event_ids))).all()
        outbox_rows = db.scalars(select(OutboxRecord).where(OutboxRecord.event_id.in_(event_ids))).all()
        receipts = db.scalars(select(ProcessingReceipt).where(ProcessingReceipt.event_id.in_(event_ids))).all()
        runs = db.scalars(select(EvaluationRun).where(EvaluationRun.event_id.in_(event_ids))).all()
    assert len(event_rows) == len(outbox_rows) == len(receipts) == len(runs) == 2
    assert {row.status for row in outbox_rows} == {"published"}
    assert {row.status for row in receipts} == {"processed"}
    assert {row.outcome for row in runs} == {"inconclusive"}
    stream_event_ids = {
        fields.get("event_id")
        for _message_id, fields in redis_client.xrange("sentinelx:voice-events", min="-", max="+")
        if fields.get("event_id") in event_ids
    }
    assert stream_event_ids == set(event_ids), stream_event_ids

    with Session() as db:
        credential = issue_producer_credential(
            db, tenant_id=tenant, agent_id=agent, name="Task 012 smoke producer", pepper=pepper
        )
    headers = {"Authorization": f"Bearer {credential.token}"}
    fact_bodies = [
        {
            "fact_id": f"{prefix}-identity", "schema_version": 1, "tenant_id": tenant,
            "conversation_id": conversation, "agent_id": agent,
            "fact_type": "identity.verification",
            "fact_payload": {"subject_id": "account-smoke", "method": "document", "result": "passed",
                             "verification_reference": f"{prefix}-verify"},
            "occurred_at": events[0]["occurred_at"], "source_system": "task012-test-producer",
            "evidence_references": [make_evidence_reference(event_ids[0], 1, texts[0]).model_dump(mode="json")],
        },
        {
            "fact_id": f"{prefix}-action", "schema_version": 1, "tenant_id": tenant,
            "conversation_id": conversation, "agent_id": agent,
            "fact_type": "sensitive_action.executed",
            "fact_payload": {"subject_id": "account-smoke", "action_type": "payment",
                             "action_reference": f"{prefix}-payment"},
            "occurred_at": events[1]["occurred_at"], "source_system": "task012-test-producer",
            "evidence_references": [make_evidence_reference(event_ids[1], 2, texts[1]).model_dump(mode="json")],
        },
    ]
    for fact_body in fact_bodies:
        status, body, _latency = post_json("/api/v1/facts", fact_body, headers=headers)
        assert status == 202 and body["status"] == "accepted", (status, body)

    with Session() as db:
        replay = replay_conversation_policy(
            db, tenant_id=tenant, conversation_id=conversation, policy_id=policy_id,
            policy_version=draft.version, boundary_sequence_no=2, boundary_event_id=event_ids[1],
        )
    assert replay.completeness_status.value == "complete_relative_to_boundary"
    assert replay.evaluation.outcome.value == "pass", replay.evaluation
    with Session() as db:
        before = db.scalar(select(func.count()).select_from(EvaluationRun).where(EvaluationRun.event_id.in_(event_ids)))
    with Session() as db:
        duplicate_replay = replay_conversation_policy(
            db, tenant_id=tenant, conversation_id=conversation, policy_id=policy_id,
            policy_version=draft.version, boundary_sequence_no=2, boundary_event_id=event_ids[1],
        )
    with Session() as db:
        after = db.scalar(select(func.count()).select_from(EvaluationRun).where(EvaluationRun.event_id.in_(event_ids)))
        fact_count = db.scalar(select(func.count()).select_from(StructuredFactRecord).where(
            StructuredFactRecord.tenant_id == tenant
        ))
        replay_count = db.scalar(select(func.count()).select_from(ConversationEvaluationReplay).where(
            ConversationEvaluationReplay.tenant_id == tenant
        ))
        link_count = db.scalar(select(func.count()).select_from(ConversationEvaluationReplayFact).where(
            ConversationEvaluationReplayFact.replay_id == replay.replay_id
        ))
    assert duplicate_replay.status == "duplicate" and duplicate_replay.replay_id == replay.replay_id
    assert before == after == 2 and fact_count == link_count == 2 and replay_count == 1

    print(json.dumps({
        "status": "passed",
        "tenant_id": tenant,
        "events": len(event_rows),
        "outbox_published": len(outbox_rows),
        "redis_stream_entries": len(stream_event_ids),
        "processing_receipts": len(receipts),
        "event_evaluation_runs": len(runs),
        "authenticated_facts": fact_count,
        "replay_id": replay.replay_id,
        "replay_duplicate_status": duplicate_replay.status,
        "replay_outcome": replay.evaluation.outcome.value,
        "replay_completeness": replay.completeness_status.value,
        "database_snapshot": database_snapshot(tenant),
        "host": {"platform": platform.platform(), "python": platform.python_version()},
    }, indent=2))
    close_clients()


def _events_consumed(event_ids: list[str]) -> bool:
    with Session() as db:
        count = db.scalar(select(func.count()).select_from(ProcessingReceipt).where(
            ProcessingReceipt.event_id.in_(event_ids), ProcessingReceipt.status == "processed"
        ))
        published = db.scalar(select(func.count()).select_from(OutboxRecord).where(
            OutboxRecord.event_id.in_(event_ids), OutboxRecord.status == "published"
        ))
        return count == len(event_ids) and published == len(event_ids)


if __name__ == "__main__":
    main()
