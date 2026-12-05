import pytest
from pydantic import ValidationError

from src.schemas.events import make_evidence_reference
from src.schemas.facts import StructuredFactIn


def valid_fact(**overrides):
    value = {
        "fact_id": "fact-1", "schema_version": 1, "tenant_id": "tenant-1",
        "conversation_id": "conversation-1", "agent_id": "agent-1",
        "fact_type": "identity.verification",
        "fact_payload": {
            "subject_id": "account-1", "method": "document", "result": "passed",
            "verification_reference": "verification-123",
        },
        "occurred_at": "2026-12-04T12:00:00+02:00", "source_system": "voice-agent-v1",
        "evidence_references": [make_evidence_reference("event-1", 4, "customer verified")],
    }
    value.update(overrides)
    return value


def test_valid_fact_normalizes_timestamp_to_utc():
    fact = StructuredFactIn.model_validate(valid_fact())
    assert fact.occurred_at.isoformat() == "2026-12-04T10:00:00+00:00"


@pytest.mark.parametrize("override", [
    {"schema_version": 2}, {"fact_type": "unknown.type"},
    {"occurred_at": "2026-12-04T12:00:00"}, {"recorded_at": "2026-12-04T12:00:00Z"},
    {"fact_payload": {"subject_id": "x", "method": "document", "result": "passed",
                       "verification_reference": "ref", "unexpected": True}},
    {"fact_payload": {"subject_id": "x"}}, {"tenant_id": "   "},
])
def test_rejects_invalid_contract_fields(override):
    with pytest.raises(ValidationError):
        StructuredFactIn.model_validate(valid_fact(**override))


def test_rejects_malformed_evidence_reference():
    with pytest.raises(ValidationError):
        StructuredFactIn.model_validate(valid_fact(evidence_references=[{
            "event_id": "event-1", "sequence_no": 4, "content_sha256": "not-a-hash",
        }]))
