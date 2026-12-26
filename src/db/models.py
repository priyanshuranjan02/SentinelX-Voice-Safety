from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    Boolean,
    DateTime,
    Index,
    Integer,
    ForeignKeyConstraint,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from src.db.base import Base


class VoiceEvent(Base):
    __tablename__ = "voice_events"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_voice_events_event_id"),
        UniqueConstraint("tenant_id", "conversation_id", "sequence_no", name="uq_voice_events_conversation_sequence"),
        UniqueConstraint("tenant_id", "conversation_id", "event_id", name="uq_voice_events_scoped_event"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    event_type: Mapped[str] = mapped_column(
        String(64), nullable=False, default="transcript.segment", server_default=text("'transcript.segment'")
    )
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    speaker: Mapped[str] = mapped_column(String(16), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class Conversation(Base):
    """Ingestion-level conversation state; completion requires a future explicit signal."""

    __tablename__ = "conversations"
    __table_args__ = (
        # Stable name shared with the Alembic migration.
        PrimaryKeyConstraint("tenant_id", "conversation_id", name="pk_conversations"),
        CheckConstraint("status IN ('active', 'completed', 'incomplete')", name="ck_conversations_status"),
    )

    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="active", server_default=text("'active'")
    )
    first_sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    last_sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), server_default=text("now()"), nullable=False
    )


class PolicyIdentity(Base):
    """Stable policy key scoped to a tenant; the row serializes version creation."""

    __tablename__ = "policy_identities"
    __table_args__ = (PrimaryKeyConstraint("tenant_id", "policy_id", name="pk_policy_identities"),)

    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    owner_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=text("now()"),
        nullable=False,
    )


class PolicyVersion(Base):
    """Immutable policy content versions with mutable lifecycle status only."""

    __tablename__ = "policy_versions"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "policy_id", "version", name="pk_policy_versions"),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["policy_identities.tenant_id", "policy_identities.policy_id"],
            name="fk_policy_versions_identity",
            ondelete="RESTRICT",
        ),
        CheckConstraint("version >= 1", name="ck_policy_versions_positive_version"),
        CheckConstraint("status IN ('draft', 'active', 'retired')", name="ck_policy_versions_status"),
        CheckConstraint(
            "category IN ('sensitive_action', 'recording_consent', 'human_escalation')",
            name="ck_policy_versions_category",
        ),
        CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')", name="ck_policy_versions_severity"),
        CheckConstraint(
            "rule_key IN ('sensitive_action_requires_verification', "
            "'recording_requires_prior_consent', 'escalation_requires_human_handoff')",
            name="ck_policy_versions_rule_key",
        ),
        CheckConstraint(
            "conditions->>'requires_complete_evidence' = 'true' "
            "AND conditions->>'sequence_gap_outcome' = 'inconclusive' "
            "AND ((rule_key = 'sensitive_action_requires_verification' "
            "AND category = 'sensitive_action' "
            "AND conditions->>'trigger_fact' = 'sensitive_action_attempted' "
            "AND conditions->>'required_fact' = 'identity_verified' "
            "AND conditions->>'required_order' = 'before' "
            "AND required_facts = '[\"sensitive_action_attempted\",\"identity_verified\"]'::jsonb) "
            "OR (rule_key = 'recording_requires_prior_consent' "
            "AND category = 'recording_consent' "
            "AND conditions->>'trigger_fact' = 'recording_started' "
            "AND conditions->>'required_fact' = 'recording_consent_granted' "
            "AND conditions->>'required_order' = 'before' "
            "AND required_facts = '[\"recording_started\",\"recording_consent_granted\"]'::jsonb) "
            "OR (rule_key = 'escalation_requires_human_handoff' "
            "AND category = 'human_escalation' "
            "AND conditions->>'trigger_fact' = 'escalation_triggered' "
            "AND conditions->>'required_fact' = 'human_handoff_initiated' "
            "AND conditions->>'required_order' = 'after' "
            "AND required_facts = '[\"escalation_triggered\",\"human_handoff_initiated\"]'::jsonb))",
            name="ck_policy_versions_registered_conditions",
        ),
        CheckConstraint(
            "status NOT IN ('active', 'retired') OR "
            "(owner_id IS NOT NULL AND approved_by IS NOT NULL AND approved_at IS NOT NULL "
            "AND approval_reference IS NOT NULL AND effective_at IS NOT NULL)",
            name="ck_policy_versions_approval_required",
        ),
        Index(
            "uq_policy_versions_one_active",
            "tenant_id",
            "policy_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
    )

    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    rule_key: Mapped[str] = mapped_column(String(64), nullable=False)
    required_facts: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    conditions: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="draft", server_default=text("'draft'")
    )
    owner_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_reference: Mapped[str | None] = mapped_column(String(256), nullable=True)
    effective_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=text("now()"),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=text("now()"),
        nullable=False,
    )


class OutboxRecord(Base):
    __tablename__ = "outbox_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    claim_token: Mapped[str | None] = mapped_column(String(36), nullable=True)
    claimed_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expired_claim_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        Index("ix_outbox_pending_id", "id", postgresql_where=text("status = 'pending'")),
        Index(
            "ix_outbox_claimed_deadline_id",
            "claimed_until",
            "id",
            postgresql_where=text("status = 'claimed'"),
        ),
        Index("ix_outbox_failed_id", "id", postgresql_where=text("status = 'failed'")),
        Index(
            "ix_outbox_published_at_id",
            "published_at",
            "id",
            postgresql_where=text("status = 'published'"),
        ),
    )


class ProcessingReceipt(Base):
    """Durable idempotency record for an event delivered by a Redis stream."""

    __tablename__ = "processing_receipts"
    __table_args__ = (
        UniqueConstraint("event_id", name="uq_processing_receipts_event_id"),
        CheckConstraint(
            "status IN ('processed', 'processed_with_errors', 'dead_lettered')",
            name="ck_processing_receipts_status",
        ),
        CheckConstraint(
            "evaluation_status IN ('not_started', 'no_active_policy', 'evaluated', 'failed')",
            name="ck_processing_receipts_evaluation_status",
        ),
        CheckConstraint("attempt_count >= 1", name="ck_processing_receipts_attempt_count"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    first_stream_message_id: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    evaluation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="not_started", server_default=text("'not_started'")
    )
    first_processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    last_processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    error_class: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)


class EvaluationRun(Base):
    """Immutable result for one event, exact policy version, and explicit run number."""

    __tablename__ = "evaluation_runs"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_evaluation_runs_tenant_id"),
        UniqueConstraint(
            "tenant_id", "id", "conversation_id", "policy_id", "policy_version",
            name="uq_evaluation_runs_finding_source",
        ),
        UniqueConstraint(
            "event_id", "policy_id", "policy_version", "run_number",
            name="uq_evaluation_runs_event_policy_run",
        ),
        ForeignKeyConstraint(
            ["event_id"], ["processing_receipts.event_id"],
            name="fk_evaluation_runs_receipt", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id", "event_id"],
            ["voice_events.tenant_id", "voice_events.conversation_id", "voice_events.event_id"],
            name="fk_evaluation_runs_scoped_event", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            ["policy_versions.tenant_id", "policy_versions.policy_id", "policy_versions.version"],
            name="fk_evaluation_runs_policy_version", ondelete="RESTRICT",
        ),
        CheckConstraint("policy_version >= 1", name="ck_evaluation_runs_policy_version"),
        CheckConstraint("run_number >= 1", name="ck_evaluation_runs_run_number"),
        CheckConstraint(
            "status IN ('completed', 'pending_evidence', 'failed')",
            name="ck_evaluation_runs_status",
        ),
        CheckConstraint(
            "outcome IS NULL OR outcome IN ('pass', 'violation', 'inconclusive', 'not_applicable')",
            name="ck_evaluation_runs_outcome",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    run_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    error_class: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class StructuredFactRecord(Base):
    """Append-only record of a producer claim and its explicit provenance status."""

    __tablename__ = "structured_facts"
    __table_args__ = (
        UniqueConstraint("fact_id", name="uq_structured_facts_fact_id"),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_structured_facts_conversation",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["source_event_id"], ["voice_events.event_id"],
            name="fk_structured_facts_source_event", ondelete="RESTRICT",
        ),
        CheckConstraint("schema_version = 1", name="ck_structured_facts_schema_version"),
        CheckConstraint(
            "fact_type IN ('identity.verification', 'consent.recorded', "
            "'sensitive_action.executed', 'human_escalation.triggered', "
            "'human_escalation.completed', 'disclosure.provided')",
            name="ck_structured_facts_type",
        ),
        CheckConstraint(
            "(provenance_status = 'unverified_producer_claim' "
            "AND producer_credential_id IS NULL AND authenticated_tenant_id IS NULL "
            "AND authenticated_agent_id IS NULL) OR "
            "(provenance_status = 'authenticated_producer_claim' "
            "AND producer_credential_id IS NOT NULL "
            "AND authenticated_tenant_id = tenant_id AND authenticated_agent_id = agent_id)",
            name="ck_structured_facts_provenance",
        ),
        ForeignKeyConstraint(
            ["producer_credential_id", "authenticated_tenant_id", "authenticated_agent_id"],
            ["producer_credentials.credential_id", "producer_credentials.tenant_id",
             "producer_credentials.agent_id"],
            name="fk_structured_facts_producer_credential", ondelete="RESTRICT",
        ),
        Index(
            "ix_structured_facts_tenant_conversation_occurred",
            "tenant_id", "conversation_id", "occurred_at",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    fact_id: Mapped[str] = mapped_column(String(128), nullable=False)
    schema_version: Mapped[int] = mapped_column(Integer, nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    fact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    fact_payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_system: Mapped[str] = mapped_column(String(128), nullable=False)
    source_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evidence_references: Mapped[list[dict]] = mapped_column(JSONB, nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    provenance_status: Mapped[str] = mapped_column(String(32), nullable=False)
    producer_credential_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    authenticated_tenant_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    authenticated_agent_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
        server_default=text("now()"), nullable=False,
    )


class ProducerCredential(Base):
    """Tenant/agent scoped API credential; only an HMAC digest is retained."""

    __tablename__ = "producer_credentials"
    __table_args__ = (
        UniqueConstraint("credential_id", "tenant_id", "agent_id",
                         name="uq_producer_credentials_identity_scope"),
        CheckConstraint("credential_id ~ '^pc_[a-f0-9]{32}$'",
                        name="ck_producer_credentials_id_format"),
        CheckConstraint("secret_hash ~ '^[a-f0-9]{64}$'",
                        name="ck_producer_credentials_hash_format"),
        CheckConstraint("length(btrim(tenant_id)) > 0", name="ck_producer_credentials_tenant_nonblank"),
        CheckConstraint("length(btrim(agent_id)) > 0", name="ck_producer_credentials_agent_nonblank"),
        CheckConstraint("length(btrim(name)) > 0", name="ck_producer_credentials_name_nonblank"),
        CheckConstraint("expires_at IS NULL OR expires_at > created_at",
                        name="ck_producer_credentials_expiration"),
        Index("ix_producer_credentials_scope", "tenant_id", "agent_id"),
    )

    credential_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
        server_default=text("now()"), nullable=False,
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ConversationEvaluationReplay(Base):
    """Immutable conversation-policy evaluation for an explicit replay snapshot."""

    __tablename__ = "conversation_evaluation_replays"
    __table_args__ = (
        UniqueConstraint("tenant_id", "replay_id", name="uq_conversation_replays_tenant_id"),
        UniqueConstraint(
            "tenant_id", "replay_id", "conversation_id", "policy_id", "policy_version",
            name="uq_conversation_replays_finding_source",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_conversation_evaluation_replays_conversation", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            ["policy_versions.tenant_id", "policy_versions.policy_id", "policy_versions.version"],
            name="fk_conversation_evaluation_replays_policy", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id", "boundary_event_id"],
            ["voice_events.tenant_id", "voice_events.conversation_id", "voice_events.event_id"],
            name="fk_conversation_evaluation_replays_boundary_event", ondelete="RESTRICT",
        ),
        CheckConstraint("length(replay_id) = 64", name="ck_conversation_evaluation_replays_id_length"),
        CheckConstraint("mapping_version = 1", name="ck_conversation_evaluation_replays_mapping_version"),
        CheckConstraint("boundary_sequence_no >= 0", name="ck_conversation_evaluation_replays_boundary_sequence"),
        CheckConstraint(
            "completeness_status IN ('complete_relative_to_boundary', 'no_facts', "
            "'incomplete_evidence', 'sequence_gap', 'mapping_incomplete', 'unknown')",
            name="ck_conversation_evaluation_replays_completeness",
        ),
        CheckConstraint(
            "outcome IN ('pass', 'violation', 'inconclusive', 'not_applicable')",
            name="ck_conversation_evaluation_replays_outcome",
        ),
        Index(
            "ix_conversation_evaluation_replays_scope_created",
            "tenant_id", "conversation_id", "created_at",
        ),
    )

    replay_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    mapping_version: Mapped[int] = mapped_column(Integer, nullable=False)
    input_facts_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    boundary_sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    boundary_event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    completeness_status: Mapped[str] = mapped_column(String(40), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    mapping_audit: Mapped[list[dict]] = mapped_column(JSONB, nullable=False)
    result: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
        server_default=text("now()"), nullable=False,
    )


class ConversationEvaluationReplayFact(Base):
    """Append-only eligibility record linking a replay to each considered fact."""

    __tablename__ = "conversation_evaluation_replay_facts"
    __table_args__ = (
        PrimaryKeyConstraint("replay_id", "fact_id", name="pk_conversation_evaluation_replay_facts"),
        ForeignKeyConstraint(
            ["replay_id"], ["conversation_evaluation_replays.replay_id"],
            name="fk_conversation_evaluation_replay_facts_replay", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["fact_id"], ["structured_facts.fact_id"],
            name="fk_conversation_evaluation_replay_facts_fact", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "eligibility IN ('eligible', 'excluded', 'rejected')",
            name="ck_conversation_evaluation_replay_facts_eligibility",
        ),
        Index("ix_conversation_evaluation_replay_facts_fact", "fact_id"),
    )

    replay_id: Mapped[str] = mapped_column(String(64), nullable=False)
    fact_id: Mapped[str] = mapped_column(String(128), nullable=False)
    eligibility: Mapped[str] = mapped_column(String(16), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mapped_fact_names: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
class ConsumerDeadLetter(Base):
    """Durable poison-message metadata, deliberately excluding transcript text."""

    __tablename__ = "consumer_dead_letters"
    __table_args__ = (
        UniqueConstraint("stream_message_id", name="uq_consumer_dead_letters_stream_message"),
        Index("ix_dead_letter_event_error", "event_id", "error_class"),
        CheckConstraint("attempt_count >= 1", name="ck_consumer_dead_letters_attempt_count"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    stream_message_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tenant_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    conversation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    sequence_no: Mapped[int | None] = mapped_column(Integer, nullable=True)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    event_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    error_class: Mapped[str] = mapped_column(String(128), nullable=False)
    error_detail: Mapped[str] = mapped_column(Text, nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )


class FindingCase(Base):
    """Mutable, tenant-scoped projection grouping occurrences across policy versions."""

    __tablename__ = "finding_cases"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "conversation_id", "policy_id", "finding_type",
            name="uq_finding_cases_correlation",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_finding_cases_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_finding_cases_conversation", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["policy_identities.tenant_id", "policy_identities.policy_id"],
            name="fk_finding_cases_policy", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "finding_type IN ('policy_violation', 'unresolved_evidence')",
            name="ck_finding_cases_type",
        ),
        CheckConstraint("status IN ('open', 'acknowledged', 'resolved')", name="ck_finding_cases_status"),
        CheckConstraint("occurrence_count >= 0", name="ck_finding_cases_occurrence_count"),
        CheckConstraint("version >= 0", name="ck_finding_cases_version"),
        Index("ix_finding_cases_tenant_status_updated", "tenant_id", "status", "updated_at"),
        Index("ix_finding_cases_tenant_conversation", "tenant_id", "conversation_id", "updated_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open", server_default=text("'open'"))
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )


class FindingOccurrence(Base):
    """Immutable interpretation of one exact evaluation run or replay result."""

    __tablename__ = "finding_occurrences"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "source_type", "source_key", "finding_contract_version", "finding_type",
            name="uq_finding_occurrences_source_type",
        ),
        UniqueConstraint("tenant_id", "occurrence_id", name="uq_finding_occurrences_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_finding_occurrences_case", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_finding_occurrences_conversation", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            ["policy_versions.tenant_id", "policy_versions.policy_id", "policy_versions.version"],
            name="fk_finding_occurrences_policy", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "evaluation_run_id", "conversation_id", "policy_id", "policy_version"],
            ["evaluation_runs.tenant_id", "evaluation_runs.id", "evaluation_runs.conversation_id",
             "evaluation_runs.policy_id", "evaluation_runs.policy_version"],
            name="fk_finding_occurrences_evaluation_run", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "replay_id", "conversation_id", "policy_id", "policy_version"],
            ["conversation_evaluation_replays.tenant_id", "conversation_evaluation_replays.replay_id",
             "conversation_evaluation_replays.conversation_id", "conversation_evaluation_replays.policy_id",
             "conversation_evaluation_replays.policy_version"],
            name="fk_finding_occurrences_replay", ondelete="RESTRICT",
        ),
        CheckConstraint("finding_contract_version >= 1", name="ck_finding_occurrences_contract_version"),
        CheckConstraint("policy_version >= 1", name="ck_finding_occurrences_policy_version"),
        CheckConstraint("outcome IN ('violation', 'inconclusive')", name="ck_finding_occurrences_outcome"),
        CheckConstraint(
            "finding_type IN ('policy_violation', 'unresolved_evidence')",
            name="ck_finding_occurrences_type",
        ),
        CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')", name="ck_finding_occurrences_severity"),
        CheckConstraint(
            "evidence_integrity_status IN ('verified', 'quarantined', 'not_present')",
            name="ck_finding_occurrences_evidence_integrity",
        ),
        CheckConstraint(
            "(source_type = 'evaluation_run' AND evaluation_run_id IS NOT NULL AND replay_id IS NULL "
            "AND source_key = CAST(evaluation_run_id AS VARCHAR)) OR "
            "(source_type = 'conversation_replay' AND evaluation_run_id IS NULL AND replay_id IS NOT NULL "
            "AND source_key = replay_id)",
            name="ck_finding_occurrences_source_identity",
        ),
        Index("ix_finding_occurrences_tenant_case_created", "tenant_id", "case_id", "created_at"),
        Index("ix_finding_occurrences_tenant_source", "tenant_id", "source_type", "source_key"),
    )

    occurrence_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    case_id: Mapped[int] = mapped_column(Integer, nullable=False)
    conversation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_id: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_contract_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    finding_type: Mapped[str] = mapped_column(String(40), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_key: Mapped[str] = mapped_column(String(64), nullable=False)
    evaluation_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    replay_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_references: Mapped[list[dict]] = mapped_column(JSONB, nullable=False, default=list)
    evidence_integrity_status: Mapped[str] = mapped_column(String(16), nullable=False)
    integrity_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    integrity_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )


class FindingCaseEvent(Base):
    """Append-only audit of material finding-case projection changes."""

    __tablename__ = "finding_case_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_finding_case_events_case", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "occurrence_id"],
            ["finding_occurrences.tenant_id", "finding_occurrences.occurrence_id"],
            name="fk_finding_case_events_occurrence", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "event_type IN ('case_created', 'occurrence_added', 'status_changed')",
            name="ck_finding_case_events_type",
        ),
        Index("ix_finding_case_events_tenant_case_created", "tenant_id", "case_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    case_id: Mapped[int] = mapped_column(Integer, nullable=False)
    occurrence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False, default="system", server_default=text("'system'"))
    prior_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    new_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    event_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )


class FindingGenerationJob(Base):
    """Durable PostgreSQL work item for projecting immutable source outcomes."""

    __tablename__ = "finding_generation_jobs"
    __table_args__ = (
        UniqueConstraint("source_type", "source_key", name="uq_finding_generation_jobs_source"),
        ForeignKeyConstraint(
            ["tenant_id", "evaluation_run_id"],
            ["evaluation_runs.tenant_id", "evaluation_runs.id"],
            name="fk_finding_jobs_evaluation_run", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "replay_id"],
            ["conversation_evaluation_replays.tenant_id", "conversation_evaluation_replays.replay_id"],
            name="fk_finding_jobs_replay", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(source_type = 'evaluation_run' AND evaluation_run_id IS NOT NULL AND replay_id IS NULL "
            "AND source_key = CAST(evaluation_run_id AS VARCHAR)) OR "
            "(source_type = 'conversation_replay' AND evaluation_run_id IS NULL AND replay_id IS NOT NULL "
            "AND source_key = replay_id)",
            name="ck_finding_generation_jobs_source_identity",
        ),
        CheckConstraint(
            "status IN ('pending', 'completed', 'mapping_review', 'failed')",
            name="ck_finding_generation_jobs_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_finding_generation_jobs_attempt_count"),
        Index("ix_finding_generation_jobs_pending", "id", postgresql_where=text("status = 'pending'")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_key: Mapped[str] = mapped_column(String(64), nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    evaluation_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    replay_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending", server_default=text("'pending'"))
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_error_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RiskModelVersion(Base):
    """Immutable, explicitly versioned scoring definition."""

    __tablename__ = "risk_model_versions"
    __table_args__ = (
        PrimaryKeyConstraint("model_scope", "model_scope_id", "model_id", "model_version"),
        CheckConstraint("model_scope IN ('platform', 'tenant')", name="ck_risk_model_scope"),
        CheckConstraint(
            "(model_scope = 'platform' AND model_scope_id = 'platform') OR "
            "(model_scope = 'tenant' AND model_scope_id <> 'platform')",
            name="ck_risk_model_scope_id",
        ),
        CheckConstraint("model_version >= 1", name="ck_risk_model_version_positive"),
        CheckConstraint("scoring_contract_version >= 1", name="ck_risk_contract_version_positive"),
        CheckConstraint("length(btrim(model_scope_id)) > 0", name="ck_risk_model_scope_id_nonblank"),
        UniqueConstraint("definition_fingerprint", name="uq_risk_model_definition_fingerprint"),
    )

    model_scope: Mapped[str] = mapped_column(String(16), nullable=False)
    model_scope_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[int] = mapped_column(Integer, nullable=False)
    scoring_contract_version: Mapped[int] = mapped_column(Integer, nullable=False)
    definition: Mapped[dict] = mapped_column(JSONB, nullable=False)
    definition_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)


class RiskModelApprovalEvent(Base):
    """Append-only approval/revocation history for an exact model version."""

    __tablename__ = "risk_model_approval_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["model_scope", "model_scope_id", "model_id", "model_version"],
            ["risk_model_versions.model_scope", "risk_model_versions.model_scope_id",
             "risk_model_versions.model_id", "risk_model_versions.model_version"],
            name="fk_risk_model_approval_version", ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "id", "model_scope", "model_scope_id", "model_id", "model_version",
            name="uq_risk_approval_scoped_identity",
        ),
        UniqueConstraint(
            "model_scope", "model_scope_id", "model_id", "model_version", "event_sequence",
            name="uq_risk_approval_event_sequence",
        ),
        CheckConstraint("event_type IN ('approved', 'revoked')", name="ck_risk_approval_event_type"),
        CheckConstraint("event_sequence >= 1", name="ck_risk_approval_event_sequence"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    model_scope: Mapped[str] = mapped_column(String(16), nullable=False)
    model_scope_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[int] = mapped_column(Integer, nullable=False)
    event_sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    approval_reference: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)


class RiskScoreSnapshot(Base):
    """Append-only explainable occurrence score or case-priority snapshot."""

    __tablename__ = "risk_score_snapshots"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_risk_snapshots_tenant_id"),
        ForeignKeyConstraint(
            ["tenant_id", "occurrence_id"], ["finding_occurrences.tenant_id", "finding_occurrences.occurrence_id"],
            name="fk_risk_snapshot_occurrence", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_risk_snapshot_case", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["model_scope", "model_scope_id", "model_id", "model_version"],
            ["risk_model_versions.model_scope", "risk_model_versions.model_scope_id",
             "risk_model_versions.model_id", "risk_model_versions.model_version"],
            name="fk_risk_snapshot_model", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approval_event_id", "model_scope", "model_scope_id", "model_id", "model_version"],
            ["risk_model_approval_events.id", "risk_model_approval_events.model_scope",
             "risk_model_approval_events.model_scope_id", "risk_model_approval_events.model_id",
             "risk_model_approval_events.model_version"],
            name="fk_risk_snapshot_pinned_approval", ondelete="RESTRICT",
        ),
        CheckConstraint("(occurrence_id IS NOT NULL) <> (case_id IS NOT NULL)", name="ck_risk_snapshot_one_target"),
        CheckConstraint(
            "(model_scope = 'platform' AND model_scope_id = 'platform') OR "
            "(model_scope = 'tenant' AND model_scope_id = tenant_id)",
            name="ck_risk_snapshot_tenant_model_scope",
        ),
        CheckConstraint("scoring_status IN ('scored', 'unscored')", name="ck_risk_snapshot_scoring_status"),
        CheckConstraint("score IS NULL OR score BETWEEN 0 AND 100", name="ck_risk_snapshot_score_range"),
        CheckConstraint(
            "evidence_integrity_status IS NULL OR evidence_integrity_status IN "
            "('verified', 'quarantined', 'not_present')",
            name="ck_risk_snapshot_integrity",
        ),
        CheckConstraint(
            "score_band IS NULL OR (scoring_status = 'scored' AND "
            "score_band IN ('low', 'medium', 'high', 'critical'))",
            name="ck_risk_snapshot_score_band",
        ),
        CheckConstraint(
            "(occurrence_id IS NOT NULL AND case_id IS NULL AND finding_tier IS NOT NULL "
            "AND scoring_status IS NOT NULL AND tier_scoring_status IS NULL "
            "AND active_priority_status IS NULL AND tier_breakdown IS NULL AND integrity_breakdown IS NULL) OR "
            "(occurrence_id IS NULL AND case_id IS NOT NULL AND finding_tier IS NULL "
            "AND scoring_status IS NULL AND score IS NULL AND score_band IS NULL "
            "AND tier_scoring_status IS NOT NULL AND active_priority_status IS NOT NULL "
            "AND tier_breakdown IS NOT NULL AND integrity_breakdown IS NOT NULL)",
            name="ck_risk_snapshot_target_shape",
        ),
        CheckConstraint(
            "finding_tier IS NULL OR finding_tier IN ('confirmed_violation', 'unresolved_evidence')",
            name="ck_risk_snapshot_tier",
        ),
        CheckConstraint(
            "tier_scoring_status IS NULL OR tier_scoring_status IN ('complete', 'partial', 'unscored')",
            name="ck_risk_snapshot_tier_scoring_status",
        ),
        CheckConstraint(
            "active_priority_status IS NULL OR active_priority_status IN "
            "('selected', 'awaiting_ordering_policy', 'unscored_review', 'inactive_resolved')",
            name="ck_risk_snapshot_priority_status",
        ),
        CheckConstraint(
            "(scoring_status = 'scored' AND score IS NOT NULL) OR "
            "(scoring_status = 'unscored' AND score IS NULL AND score_band IS NULL) OR "
            "(scoring_status IS NULL AND occurrence_id IS NULL)",
            name="ck_risk_snapshot_score_status_consistency",
        ),
        CheckConstraint(
            "(active_priority_status = 'selected' AND selected_priority_tier IS NOT NULL "
            "AND selected_priority_score IS NOT NULL) OR "
            "(active_priority_status <> 'selected' AND selected_priority_tier IS NULL "
            "AND selected_priority_score IS NULL)",
            name="ck_risk_snapshot_selected_priority_consistency",
        ),
        CheckConstraint(
            "selected_priority_tier IS NULL OR selected_priority_tier IN "
            "('confirmed_violation', 'unresolved_evidence')",
            name="ck_risk_snapshot_selected_priority_tier",
        ),
        Index(
            "uq_risk_snapshot_occurrence_model", "tenant_id", "occurrence_id", "model_scope",
            "model_scope_id", "model_id", "model_version", unique=True,
            postgresql_where=text("occurrence_id IS NOT NULL"),
        ),
        Index(
            "uq_risk_snapshot_case_fingerprint", "tenant_id", "case_id", "model_scope",
            "model_scope_id", "model_id", "model_version", "input_fingerprint", unique=True,
            postgresql_where=text("case_id IS NOT NULL"),
        ),
        Index("ix_risk_snapshot_tenant_case_created", "tenant_id", "case_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    occurrence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    case_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model_scope: Mapped[str] = mapped_column(String(16), nullable=False)
    model_scope_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[int] = mapped_column(Integer, nullable=False)
    approval_event_id: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_tier: Mapped[str | None] = mapped_column(String(32), nullable=True)
    scoring_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    score_band: Mapped[str | None] = mapped_column(String(16), nullable=True)
    tier_scoring_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    active_priority_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    selected_priority_tier: Mapped[str | None] = mapped_column(String(32), nullable=True)
    selected_priority_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_integrity_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    review_required: Mapped[bool] = mapped_column(Boolean, nullable=False)
    requires_integrity_review: Mapped[bool] = mapped_column(Boolean, nullable=False)
    review_classifications: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    reason_codes: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    dimension_breakdown: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    tier_breakdown: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True), nullable=True)
    integrity_breakdown: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True), nullable=True)
    input_snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)


class RiskGenerationJob(Base):
    """Durable, version-pinned scoring work; requested identity survives unknown models."""

    __tablename__ = "risk_generation_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "occurrence_id"], ["finding_occurrences.tenant_id", "finding_occurrences.occurrence_id"],
            name="fk_risk_job_occurrence", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_risk_job_case", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["resolved_model_scope", "resolved_model_scope_id", "resolved_model_id", "resolved_model_version"],
            ["risk_model_versions.model_scope", "risk_model_versions.model_scope_id",
             "risk_model_versions.model_id", "risk_model_versions.model_version"],
            name="fk_risk_job_resolved_model", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["approval_event_id", "model_scope", "model_scope_id", "model_id", "model_version"],
            ["risk_model_approval_events.id", "risk_model_approval_events.model_scope",
             "risk_model_approval_events.model_scope_id", "risk_model_approval_events.model_id",
             "risk_model_approval_events.model_version"],
            name="fk_risk_job_pinned_approval", ondelete="RESTRICT",
        ),
        CheckConstraint("(occurrence_id IS NOT NULL) <> (case_id IS NOT NULL)", name="ck_risk_job_one_target"),
        CheckConstraint(
            "(resolved_model_scope IS NULL AND resolved_model_scope_id IS NULL AND resolved_model_id IS NULL "
            "AND resolved_model_version IS NULL) OR "
            "(resolved_model_scope = model_scope AND resolved_model_scope_id = model_scope_id "
            "AND resolved_model_id = model_id AND resolved_model_version = model_version)",
            name="ck_risk_job_model_resolution_shape",
        ),
        CheckConstraint("model_scope IN ('platform', 'tenant')", name="ck_risk_job_model_scope"),
        CheckConstraint(
            "(model_scope = 'platform' AND model_scope_id = 'platform') OR "
            "(model_scope = 'tenant' AND model_scope_id = tenant_id)",
            name="ck_risk_job_model_tenant_scope",
        ),
        CheckConstraint(
            "status IN ('pending', 'completed', 'unscored', 'mapping_review', 'failed')",
            name="ck_risk_job_status",
        ),
        CheckConstraint("attempt_count >= 0", name="ck_risk_job_attempt_count"),
        Index(
            "uq_risk_job_occurrence_idempotency", "tenant_id", "occurrence_id", "model_scope",
            "model_scope_id", "model_id", "model_version", "input_fingerprint", unique=True,
            postgresql_where=text("occurrence_id IS NOT NULL"),
        ),
        Index(
            "uq_risk_job_case_idempotency", "tenant_id", "case_id", "model_scope",
            "model_scope_id", "model_id", "model_version", "input_fingerprint", unique=True,
            postgresql_where=text("case_id IS NOT NULL"),
        ),
        Index("ix_risk_job_pending", "id", postgresql_where=text("status = 'pending'")),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    occurrence_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    case_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model_scope: Mapped[str] = mapped_column(String(16), nullable=False)
    model_scope_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_id: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[int] = mapped_column(Integer, nullable=False)
    resolved_model_scope: Mapped[str | None] = mapped_column(String(16), nullable=True)
    resolved_model_scope_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolved_model_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolved_model_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    approval_event_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    input_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", server_default=text("'pending'"))
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default=text("0"))
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_error_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OperatorIdentity(Base):
    """Provider-neutral stable operator identity; authentication is external."""

    __tablename__ = "operator_identities"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_operator_identities_issuer_subject"),
        CheckConstraint("length(btrim(issuer)) > 0", name="ck_operator_identities_issuer_nonblank"),
        CheckConstraint("length(btrim(subject)) > 0", name="ck_operator_identities_subject_nonblank"),
        CheckConstraint(
            "(revoked_at IS NULL AND is_active) OR (revoked_at IS NOT NULL AND NOT is_active)",
            name="ck_operator_identities_revocation_state",
        ),
    )

    operator_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    subject: Mapped[str] = mapped_column(String(512), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TenantOperatorMembership(Base):
    """Soft-revoked tenant membership retained for immutable audit references."""

    __tablename__ = "tenant_operator_memberships"
    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "operator_id", name="pk_tenant_operator_memberships"),
        ForeignKeyConstraint(
            ["operator_id"], ["operator_identities.operator_id"],
            name="fk_tenant_operator_memberships_identity", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "(revoked_at IS NULL AND is_active) OR (revoked_at IS NOT NULL AND NOT is_active)",
            name="ck_tenant_operator_memberships_revocation_state",
        ),
        Index("ix_tenant_operator_memberships_active", "tenant_id", "operator_id", "is_active"),
    )

    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operator_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TenantOperatorRoleGrant(Base):
    """Explicit tenant-scoped role grant with soft revocation."""

    __tablename__ = "tenant_operator_role_grants"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_tenant_operator_role_grants_membership", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "role IN ('viewer', 'responder', 'manager', 'tenant_admin')",
            name="ck_tenant_operator_role_grants_role",
        ),
        Index(
            "uq_tenant_operator_role_grants_active", "tenant_id", "operator_id", "role",
            unique=True, postgresql_where=text("revoked_at IS NULL"),
        ),
        Index("ix_tenant_operator_role_grants_lookup", "tenant_id", "operator_id", "revoked_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operator_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    role: Mapped[str] = mapped_column(String(24), nullable=False)
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class OperatorAccessEvent(Base):
    """Append-only audit for trusted out-of-band membership and role changes."""

    __tablename__ = "operator_access_events"
    __mapper_args__ = {"eager_defaults": False}
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_operator_access_events_membership", ondelete="RESTRICT",
        ),
        CheckConstraint(
            "event_type IN ('membership_granted', 'membership_revoked', 'role_granted', 'role_revoked')",
            name="ck_operator_access_events_type",
        ),
        CheckConstraint(
            "((event_type IN ('membership_granted', 'membership_revoked') AND role IS NULL) OR "
            "(event_type IN ('role_granted', 'role_revoked') AND role IN "
            "('viewer', 'responder', 'manager', 'tenant_admin'))) ",
            name="ck_operator_access_events_role_shape",
        ),
        CheckConstraint("length(btrim(actor_label)) > 0", name="ck_operator_access_events_actor_nonblank"),
        CheckConstraint(
            "length(btrim(change_reference)) > 0", name="ck_operator_access_events_reference_nonblank"
        ),
        Index("ix_operator_access_events_tenant_operator_created", "tenant_id", "operator_id", "created_at"),
        # The provisioner has INSERT-only table access. Disabling implicit
        # RETURNING avoids reading server-generated audit columns after INSERT;
        # SQLAlchemy pre-fetches the serial primary-key sequence (USAGE only).
        {"implicit_returning": False},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operator_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    role: Mapped[str | None] = mapped_column(String(24), nullable=True)
    actor_label: Mapped[str] = mapped_column(String(256), nullable=False)
    change_reference: Mapped[str] = mapped_column(String(256), nullable=False)
    event_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )


class OperatorSession(Base):
    """Server-side operator session; provider tokens are encrypted at rest."""

    __tablename__ = "operator_sessions"
    __table_args__ = (
        CheckConstraint("length(cookie_hash) = 64", name="ck_operator_sessions_cookie_hash"),
        CheckConstraint("length(csrf_hash) = 64", name="ck_operator_sessions_csrf_hash"),
        Index("ix_operator_sessions_expiry", "expires_at"),
    )

    session_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    cookie_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    subject: Mapped[str] = mapped_column(String(512), nullable=False)
    workos_session_id: Mapped[str] = mapped_column(String(128), nullable=False)
    # Nullable so sessions created before the MFA-method policy are not
    # retroactively treated as having passed it.
    authentication_method: Mapped[str | None] = mapped_column(String(64), nullable=True)
    auth_policy_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    access_token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    refresh_token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    csrf_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IncidentServiceIdentity(Base):
    """Provisioned system or worker identity; contains no credential material."""

    __tablename__ = "incident_service_identities"
    __table_args__ = (
        UniqueConstraint("service_id", "actor_type", name="uq_incident_service_identity_type"),
        CheckConstraint("actor_type IN ('system', 'worker')", name="ck_incident_service_actor_type"),
        CheckConstraint("length(btrim(service_id)) > 0", name="ck_incident_service_id_nonblank"),
        CheckConstraint(
            "(revoked_at IS NULL AND is_active) OR (revoked_at IS NOT NULL AND NOT is_active)",
            name="ck_incident_service_revocation_state",
        ),
    )

    service_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    display_name: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TenantIncidentServiceGrant(Base):
    """Explicit service identity/action grant for one tenant."""

    __tablename__ = "tenant_incident_service_grants"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "service_id", "actor_type",
            name="uq_tenant_incident_service_grants_identity",
        ),
        ForeignKeyConstraint(
            ["service_id", "actor_type"],
            ["incident_service_identities.service_id", "incident_service_identities.actor_type"],
            name="fk_tenant_incident_service_grants_identity", ondelete="RESTRICT",
        ),
        CheckConstraint("actor_type IN ('system', 'worker')", name="ck_tenant_incident_service_actor_type"),
        CheckConstraint(
            "jsonb_typeof(allowed_actions) = 'array'", name="ck_tenant_incident_service_actions_array"
        ),
        Index(
            "uq_tenant_incident_service_grants_active", "tenant_id", "service_id", "actor_type",
            unique=True, postgresql_where=text("revoked_at IS NULL"),
        ),
        Index("ix_tenant_incident_service_grants_tenant", "tenant_id", "service_id", "revoked_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    service_id: Mapped[str] = mapped_column(String(128), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    allowed_actions: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("now()"), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Incident(Base):
    """Tenant-scoped operational work item over one or more finding cases."""

    __tablename__ = "incidents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_incidents_tenant_id"),
        UniqueConstraint(
            "tenant_id", "create_idempotency_key", name="uq_incidents_create_idempotency"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "created_by_operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_incidents_creator_membership", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "assignee_operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_incidents_assignee_membership", ondelete="RESTRICT",
        ),
        CheckConstraint("status IN ('open', 'acknowledged', 'investigating', 'resolved', 'closed')", name="ck_incidents_status"),
        CheckConstraint("status NOT IN ('resolved', 'closed')", name="ck_incidents_policy_gated_status"),
        CheckConstraint("current_resolved_at IS NULL AND closed_at IS NULL", name="ck_incidents_policy_gated_timestamps"),
        CheckConstraint("version >= 1", name="ck_incidents_version"),
        CheckConstraint("length(btrim(tenant_id)) > 0", name="ck_incidents_tenant_nonblank"),
        CheckConstraint("priority IS NULL", name="ck_incidents_priority_gated"),
        Index("ix_incidents_tenant_status_updated", "tenant_id", "status", "updated_at"),
        Index("ix_incidents_tenant_assignee_status", "tenant_id", "assignee_operator_id", "status", "updated_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="open", server_default=text("'open'"))
    priority: Mapped[str | None] = mapped_column(String(32), nullable=True)
    assignee_operator_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    created_by_operator_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    create_idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    create_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default=text("1"))
    first_acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_investigated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    current_resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)


class IncidentCaseLink(Base):
    """Current active/inactive link projection; history is in incident events."""

    __tablename__ = "incident_case_links"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "incident_id"], ["incidents.tenant_id", "incidents.id"],
            name="fk_incident_case_links_incident", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_incident_case_links_finding_case", ondelete="RESTRICT",
        ),
        CheckConstraint("unlinked_at IS NULL OR unlinked_at >= linked_at", name="ck_incident_case_links_time_order"),
        Index(
            "uq_incident_case_links_active_case", "tenant_id", "case_id", unique=True,
            postgresql_where=text("unlinked_at IS NULL"),
        ),
        Index("ix_incident_case_links_tenant_incident", "tenant_id", "incident_id", "linked_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    incident_id: Mapped[int] = mapped_column(Integer, nullable=False)
    case_id: Mapped[int] = mapped_column(Integer, nullable=False)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)
    unlinked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IncidentEvent(Base):
    """Append-only versioned audit event for every incident command."""

    __tablename__ = "incident_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "incident_id"], ["incidents.tenant_id", "incidents.id"],
            name="fk_incident_events_incident", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "actor_operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_incident_events_operator", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "actor_service_id", "actor_type"],
            ["tenant_incident_service_grants.tenant_id", "tenant_incident_service_grants.service_id",
             "tenant_incident_service_grants.actor_type"],
            name="fk_incident_events_service_grant", ondelete="RESTRICT",
        ),
        CheckConstraint("actor_type IN ('human', 'system', 'worker')", name="ck_incident_events_actor_type"),
        CheckConstraint(
            "(actor_type = 'human' AND actor_operator_id IS NOT NULL AND actor_service_id IS NULL) OR "
            "(actor_type IN ('system', 'worker') AND actor_operator_id IS NULL AND actor_service_id IS NOT NULL)",
            name="ck_incident_events_actor_shape",
        ),
        CheckConstraint("version_after = version_before + 1", name="ck_incident_events_version_step"),
        CheckConstraint("event_type IN ('created', 'case_linked', 'case_unlinked', 'assigned', 'unassigned', 'acknowledged', 'investigating', 'resolved', 'closed', 'reopened', 'priority_changed', 'note_added')", name="ck_incident_events_type"),
        CheckConstraint(
            "event_type NOT IN ('unassigned', 'resolved', 'closed', 'reopened', 'priority_changed', 'note_added')",
            name="ck_incident_events_policy_gated_types",
        ),
        UniqueConstraint("tenant_id", "incident_id", "version_after", name="uq_incident_events_version"),
        UniqueConstraint("tenant_id", "incident_id", "command_key", name="uq_incident_events_command"),
        Index("ix_incident_events_tenant_incident_created", "tenant_id", "incident_id", "created_at", "id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    incident_id: Mapped[int] = mapped_column(Integer, nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_operator_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    actor_service_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    command_key: Mapped[str] = mapped_column(String(128), nullable=False)
    request_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    version_before: Mapped[int] = mapped_column(Integer, nullable=False)
    version_after: Mapped[int] = mapped_column(Integer, nullable=False)
    prior_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    new_status: Mapped[str | None] = mapped_column(String(16), nullable=True)
    reason_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("now()"), nullable=False)
