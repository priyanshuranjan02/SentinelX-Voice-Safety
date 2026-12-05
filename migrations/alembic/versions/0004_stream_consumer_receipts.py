"""Persist consumer delivery receipts and deterministic policy evaluation runs.

Revision ID: 0004_stream_consumer_receipts
Revises: 0003_policy_registry_v1
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004_stream_consumer_receipts"
down_revision = "0003_policy_registry_v1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "processing_receipts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("event_id", sa.String(128), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("conversation_id", sa.String(128), nullable=False),
        sa.Column("sequence_no", sa.Integer(), nullable=False),
        sa.Column("first_stream_message_id", sa.String(64), nullable=False),
        sa.Column("payload_sha256", sa.String(64), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("first_processed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_processed_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="1", nullable=False),
        sa.Column("error_class", sa.String(128), nullable=True),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.UniqueConstraint("event_id", name="uq_processing_receipts_event_id"),
        sa.CheckConstraint(
            "status IN ('processed', 'pending_evidence', 'no_active_policy', "
            "'processed_with_errors', 'dead_lettered')",
            name="ck_processing_receipts_status",
        ),
        sa.CheckConstraint("attempt_count >= 1", name="ck_processing_receipts_attempt_count"),
    )
    op.create_table(
        "evaluation_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("event_id", sa.String(128), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("conversation_id", sa.String(128), nullable=False),
        sa.Column("policy_id", sa.String(128), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("run_number", sa.Integer(), server_default="1", nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=True),
        sa.Column("reason_code", sa.String(64), nullable=True),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("error_class", sa.String(128), nullable=True),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(
            ["event_id"], ["processing_receipts.event_id"],
            name="fk_evaluation_runs_receipt", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "event_id", "policy_id", "policy_version", "run_number",
            name="uq_evaluation_runs_event_policy_run",
        ),
        sa.CheckConstraint("policy_version >= 1", name="ck_evaluation_runs_policy_version"),
        sa.CheckConstraint("run_number >= 1", name="ck_evaluation_runs_run_number"),
        sa.CheckConstraint(
            "status IN ('completed', 'pending_evidence', 'failed')",
            name="ck_evaluation_runs_status",
        ),
        sa.CheckConstraint(
            "outcome IS NULL OR outcome IN ('pass', 'violation', 'inconclusive', 'not_applicable')",
            name="ck_evaluation_runs_outcome",
        ),
    )
    op.create_index("ix_evaluation_runs_event_id", "evaluation_runs", ["event_id"])
    op.create_table(
        "consumer_dead_letters",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("stream_message_id", sa.String(64), nullable=False),
        sa.Column("event_id", sa.String(128), nullable=True),
        sa.Column("tenant_id", sa.String(128), nullable=True),
        sa.Column("conversation_id", sa.String(128), nullable=True),
        sa.Column("sequence_no", sa.Integer(), nullable=True),
        sa.Column("payload_sha256", sa.String(64), nullable=False),
        sa.Column("event_metadata", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("error_class", sa.String(128), nullable=False),
        sa.Column("error_detail", sa.Text(), nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="1", nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint(
            "stream_message_id", name="uq_consumer_dead_letters_stream_message"
        ),
        sa.CheckConstraint("attempt_count >= 1", name="ck_consumer_dead_letters_attempt_count"),
    )


def downgrade() -> None:
    raise RuntimeError(
        "Consumer receipt migration is forward-only; restore from backup rather than dropping receipt and evaluation history"
    )
