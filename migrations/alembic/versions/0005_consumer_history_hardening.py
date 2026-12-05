"""Separate receipt/evaluation state and protect immutable evaluation history.

Revision ID: 0005_consumer_history_hardening
Revises: 0004_stream_consumer_receipts
"""
from alembic import op
import sqlalchemy as sa

revision = "0005_consumer_history_hardening"
down_revision = "0004_stream_consumer_receipts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "processing_receipts",
        sa.Column(
            "evaluation_status",
            sa.String(32),
            server_default=sa.text("'not_started'"),
            nullable=False,
        ),
    )
    op.execute(
        "UPDATE processing_receipts SET evaluation_status = CASE status "
        "WHEN 'no_active_policy' THEN 'no_active_policy' "
        "WHEN 'processed' THEN 'evaluated' "
        "WHEN 'pending_evidence' THEN 'evaluated' "
        "WHEN 'processed_with_errors' THEN 'failed' "
        "ELSE 'not_started' END"
    )
    op.execute(
        "UPDATE processing_receipts SET status = 'processed' "
        "WHERE status IN ('pending_evidence', 'no_active_policy')"
    )
    op.drop_constraint("ck_processing_receipts_status", "processing_receipts", type_="check")
    op.create_check_constraint(
        "ck_processing_receipts_status",
        "processing_receipts",
        "status IN ('processed', 'processed_with_errors', 'dead_lettered')",
    )
    op.create_check_constraint(
        "ck_processing_receipts_evaluation_status",
        "processing_receipts",
        "evaluation_status IN ('not_started', 'no_active_policy', 'evaluated', 'failed')",
    )
    op.execute(
        "CREATE FUNCTION sentinelx_reject_evaluation_run_mutation() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'evaluation runs are append-only' USING ERRCODE='check_violation'; "
        "END $$"
    )
    op.execute(
        "CREATE TRIGGER trg_evaluation_runs_append_only BEFORE UPDATE OR DELETE ON evaluation_runs "
        "FOR EACH ROW EXECUTE FUNCTION sentinelx_reject_evaluation_run_mutation()"
    )


def downgrade() -> None:
    raise RuntimeError(
        "Consumer evaluation history hardening is forward-only; restore from backup rather than weakening history protection"
    )
