import pytest

from src.findings.service import _verify_evidence, finding_type_for_outcome
from src.schemas.events import make_evidence_reference


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        ("violation", "policy_violation"),
        ("inconclusive", "unresolved_evidence"),
        ("pass", None),
        ("not_applicable", None),
    ],
)
def test_current_outcome_mapping(outcome, expected):
    assert finding_type_for_outcome(outcome) == expected


def test_unknown_outcome_fails_closed():
    with pytest.raises(ValueError, match="unknown_evaluation_outcome"):
        finding_type_for_outcome("future_outcome")


class EventLookup:
    def __init__(self, event):
        self.event = event

    def scalar(self, _query):
        return self.event


def test_evidence_reference_is_revalidated_without_copying_transcript():
    class Event:
        event_id = "event-1"
        sequence_no = 3
        tenant_id = "tenant-1"
        conversation_id = "conversation-1"
        text = "private transcript content"

    reference = make_evidence_reference(Event.event_id, Event.sequence_no, Event.text)
    evidence, integrity, error, metadata = _verify_evidence(
        EventLookup(Event()),
        references=[reference.model_dump(mode="json")],
        tenant_id="tenant-1",
        conversation_id="conversation-1",
        outcome="violation",
    )
    assert integrity == "verified"
    assert error is None
    assert metadata == {}
    assert evidence == [reference.model_dump(mode="json")]
    assert "private transcript content" not in repr(evidence)


def test_missing_violation_evidence_is_quarantined_not_dropped():
    evidence, integrity, error, metadata = _verify_evidence(
        EventLookup(None),
        references=[],
        tenant_id="tenant-1",
        conversation_id="conversation-1",
        outcome="violation",
    )
    assert evidence == []
    assert integrity == "quarantined"
    assert error == "missing_violation_evidence"
    assert metadata == {}
