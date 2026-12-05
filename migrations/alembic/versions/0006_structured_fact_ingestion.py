"""Add append-only structured fact ingestion records.

Revision ID: 0006_structured_fact_ingestion
Revises: 0005_consumer_history_hardening
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_structured_fact_ingestion"
down_revision = "0005_consumer_history_hardening"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "structured_facts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("fact_id", sa.String(128), nullable=False),
        sa.Column("schema_version", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("conversation_id", sa.String(128), nullable=False),
        sa.Column("agent_id", sa.String(128), nullable=False),
        sa.Column("fact_type", sa.String(64), nullable=False),
        sa.Column("fact_payload", postgresql.JSONB(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_system", sa.String(128), nullable=False),
        sa.Column("source_event_id", sa.String(128), nullable=True),
        sa.Column("evidence_references", postgresql.JSONB(), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("provenance_status", sa.String(32), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("fact_id", name="uq_structured_facts_fact_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_structured_facts_conversation", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["source_event_id"], ["voice_events.event_id"],
            name="fk_structured_facts_source_event", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("schema_version = 1", name="ck_structured_facts_schema_version"),
        sa.CheckConstraint(
            "fact_type IN ('identity.verification', 'consent.recorded', "
            "'sensitive_action.executed', 'human_escalation.triggered', "
            "'human_escalation.completed', 'disclosure.provided')",
            name="ck_structured_facts_type",
        ),
        sa.CheckConstraint(
            "provenance_status = 'unverified_producer_claim'",
            name="ck_structured_facts_provenance",
        ),
    )
    op.create_index(
        "ix_structured_facts_tenant_conversation_occurred",
        "structured_facts", ["tenant_id", "conversation_id", "occurred_at"],
    )
    op.execute(
        "CREATE FUNCTION sentinelx_reject_structured_fact_mutation() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'structured facts are append-only' USING ERRCODE='check_violation'; "
        "END $$"
    )
    op.execute(
        "CREATE TRIGGER trg_structured_facts_append_only BEFORE UPDATE OR DELETE "
        "ON structured_facts FOR EACH ROW "
        "EXECUTE FUNCTION sentinelx_reject_structured_fact_mutation()"
    )


def downgrade() -> None:
    raise RuntimeError(
        "Structured fact history is append-only and forward-only; restore from backup to remove it"
    )
