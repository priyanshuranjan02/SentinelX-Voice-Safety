"""Persist deterministic, idempotent fact-to-policy replay snapshots.

Revision ID: 0008_fact_evaluation_replay
Revises: 0007_producer_authentication
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0008_fact_evaluation_replay"
down_revision = "0007_producer_authentication"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # event_id is already globally unique; this scoped key lets the replay boundary
    # enforce tenant/conversation ownership at the database layer as well.
    op.create_unique_constraint(
        "uq_voice_events_scoped_event", "voice_events",
        ["tenant_id", "conversation_id", "event_id"],
    )
    op.create_table(
        "conversation_evaluation_replays",
        sa.Column("replay_id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("conversation_id", sa.String(128), nullable=False),
        sa.Column("policy_id", sa.String(128), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("mapping_version", sa.Integer(), nullable=False),
        sa.Column("input_facts_fingerprint", sa.String(64), nullable=False),
        sa.Column("evidence_fingerprint", sa.String(64), nullable=False),
        sa.Column("boundary_sequence_no", sa.Integer(), nullable=False),
        sa.Column("boundary_event_id", sa.String(128), nullable=False),
        sa.Column("completeness_status", sa.String(40), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("mapping_audit", postgresql.JSONB(), nullable=False),
        sa.Column("result", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_conversation_evaluation_replays_conversation", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            ["policy_versions.tenant_id", "policy_versions.policy_id", "policy_versions.version"],
            name="fk_conversation_evaluation_replays_policy", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id", "boundary_event_id"],
            ["voice_events.tenant_id", "voice_events.conversation_id", "voice_events.event_id"],
            name="fk_conversation_evaluation_replays_boundary_event", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("length(replay_id) = 64", name="ck_conversation_evaluation_replays_id_length"),
        sa.CheckConstraint("mapping_version = 1", name="ck_conversation_evaluation_replays_mapping_version"),
        sa.CheckConstraint("boundary_sequence_no >= 0", name="ck_conversation_evaluation_replays_boundary_sequence"),
        sa.CheckConstraint(
            "completeness_status IN ('complete_relative_to_boundary', 'no_facts', "
            "'incomplete_evidence', 'sequence_gap', 'mapping_incomplete', 'unknown')",
            name="ck_conversation_evaluation_replays_completeness",
        ),
        sa.CheckConstraint(
            "outcome IN ('pass', 'violation', 'inconclusive', 'not_applicable')",
            name="ck_conversation_evaluation_replays_outcome",
        ),
    )
    op.create_index(
        "ix_conversation_evaluation_replays_scope_created", "conversation_evaluation_replays",
        ["tenant_id", "conversation_id", "created_at"],
    )
    op.create_table(
        "conversation_evaluation_replay_facts",
        sa.Column("replay_id", sa.String(64), nullable=False),
        sa.Column("fact_id", sa.String(128), nullable=False),
        sa.Column("eligibility", sa.String(16), nullable=False),
        sa.Column("reason_code", sa.String(64), nullable=True),
        sa.Column("mapped_fact_names", postgresql.JSONB(), nullable=False),
        sa.PrimaryKeyConstraint("replay_id", "fact_id", name="pk_conversation_evaluation_replay_facts"),
        sa.ForeignKeyConstraint(
            ["replay_id"], ["conversation_evaluation_replays.replay_id"],
            name="fk_conversation_evaluation_replay_facts_replay", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["fact_id"], ["structured_facts.fact_id"],
            name="fk_conversation_evaluation_replay_facts_fact", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "eligibility IN ('eligible', 'excluded', 'rejected')",
            name="ck_conversation_evaluation_replay_facts_eligibility",
        ),
    )
    op.create_index(
        "ix_conversation_evaluation_replay_facts_fact",
        "conversation_evaluation_replay_facts", ["fact_id"],
    )
    op.execute(
        "CREATE FUNCTION sentinelx_reject_conversation_replay_mutation() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'conversation evaluation replay history is append-only' "
        "USING ERRCODE='check_violation'; END $$"
    )
    op.execute(
        "CREATE TRIGGER trg_conversation_evaluation_replays_append_only "
        "BEFORE UPDATE OR DELETE ON conversation_evaluation_replays FOR EACH ROW "
        "EXECUTE FUNCTION sentinelx_reject_conversation_replay_mutation()"
    )
    op.execute(
        "CREATE TRIGGER trg_conversation_evaluation_replay_facts_append_only "
        "BEFORE UPDATE OR DELETE ON conversation_evaluation_replay_facts FOR EACH ROW "
        "EXECUTE FUNCTION sentinelx_reject_conversation_replay_mutation()"
    )


def downgrade() -> None:
    raise RuntimeError(
        "Conversation evaluation replay history is forward-only; restore from backup to remove it"
    )
