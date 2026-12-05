"""Add the versioned event envelope and ingestion-level conversation state.

Revision ID: 0002_event_conversation_v1
Revises: 0001_database_outbox_hardening
"""
from alembic import context, op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002_event_conversation_v1"
down_revision = "0001_database_outbox_hardening"
branch_labels = None
depends_on = None


def _has_table(name: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(name)


def _columns(name: str) -> set[str]:
    return {column["name"] for column in sa.inspect(op.get_bind()).get_columns(name)}


def upgrade() -> None:
    if context.is_offline_mode():
        # Offline output is the canonical fresh-database bootstrap. Existing populated
        # databases must be upgraded online so preflight and data backfill can run.
        op.add_column(
            "voice_events",
            sa.Column("schema_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        )
        op.add_column(
            "voice_events",
            sa.Column("event_type", sa.String(64), server_default=sa.text("'transcript.segment'"), nullable=False),
        )
        op.create_table(
            "conversations",
            sa.Column("tenant_id", sa.String(128), nullable=False),
            sa.Column("conversation_id", sa.String(128), nullable=False),
            sa.Column("status", sa.String(16), server_default=sa.text("'active'"), nullable=False),
            sa.Column("first_sequence_no", sa.Integer(), nullable=False),
            sa.Column("last_sequence_no", sa.Integer(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.CheckConstraint("status IN ('active', 'completed', 'incomplete')", name="ck_conversations_status"),
            sa.PrimaryKeyConstraint("tenant_id", "conversation_id", name="pk_conversations"),
        )
        op.execute(
            "UPDATE outbox_records AS o SET payload = jsonb_build_object("
            "'schema_version', 1, 'event_type', 'transcript.segment', 'received_at', "
            "COALESCE((SELECT to_char(v.received_at AT TIME ZONE 'UTC', "
            "'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM voice_events AS v "
            "WHERE v.event_id=o.event_id), to_char(o.created_at AT TIME ZONE 'UTC', "
            "'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))) || o.payload"
        )
        op.execute(
            "INSERT INTO conversations (tenant_id, conversation_id, status, first_sequence_no, last_sequence_no) "
            "SELECT tenant_id, conversation_id, "
            "CASE WHEN max(sequence_no)-min(sequence_no)+1=count(*) THEN 'active' ELSE 'incomplete' END, "
            "min(sequence_no), max(sequence_no) FROM voice_events GROUP BY tenant_id, conversation_id"
        )
        return

    if _has_table("voice_events"):
        columns = _columns("voice_events")
        if "schema_version" not in columns:
            op.add_column(
                "voice_events",
                sa.Column("schema_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
            )
        if "event_type" not in columns:
            op.add_column(
                "voice_events",
                sa.Column(
                    "event_type", sa.String(length=64), server_default=sa.text("'transcript.segment'"), nullable=False
                ),
            )

    if not _has_table("conversations"):
        op.create_table(
            "conversations",
            sa.Column("tenant_id", sa.String(length=128), nullable=False),
            sa.Column("conversation_id", sa.String(length=128), nullable=False),
            sa.Column("status", sa.String(length=16), server_default=sa.text("'active'"), nullable=False),
            sa.Column("first_sequence_no", sa.Integer(), nullable=False),
            sa.Column("last_sequence_no", sa.Integer(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.CheckConstraint(
                "status IN ('active', 'completed', 'incomplete')", name="ck_conversations_status"
            ),
            sa.PrimaryKeyConstraint("tenant_id", "conversation_id", name="pk_conversations"),
        )

    if _has_table("voice_events") and {"tenant_id", "conversation_id", "sequence_no"} <= _columns("voice_events"):
        op.execute(
            sa.text(
                "INSERT INTO conversations (tenant_id, conversation_id, status, first_sequence_no, last_sequence_no) "
                "SELECT tenant_id, conversation_id, "
                "CASE WHEN max(sequence_no) - min(sequence_no) + 1 = count(*) THEN 'active' ELSE 'incomplete' END, "
                "min(sequence_no), max(sequence_no) FROM voice_events "
                "GROUP BY tenant_id, conversation_id ON CONFLICT (tenant_id, conversation_id) DO NOTHING"
            )
        )

    if _has_table("outbox_records"):
        outbox_columns = _columns("outbox_records")
        if "payload" in outbox_columns and "created_at" in outbox_columns:
            received_expr = "NULL"
            if _has_table("voice_events"):
                voice_columns = _columns("voice_events")
                if {"event_id", "received_at"} <= voice_columns:
                    received_expr = (
                        "(SELECT to_char(v.received_at AT TIME ZONE 'UTC', "
                        "'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') "
                        "FROM voice_events AS v WHERE v.event_id=o.event_id)"
                    )
            op.execute(
                sa.text(
                    "UPDATE outbox_records AS o SET payload = jsonb_build_object("
                    "'schema_version', 1, 'event_type', 'transcript.segment', 'received_at', "
                    f"COALESCE({received_expr}, to_char(o.created_at AT TIME ZONE 'UTC', "
                    "'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))) || o.payload"
                )
            )


def downgrade() -> None:
    # Outbox JSON envelope fields are retained so an operator downgrade does not
    # rewrite already-published payloads. Relational projection columns are removed.
    if _has_table("conversations"):
        op.drop_table("conversations")
    if _has_table("voice_events"):
        columns = _columns("voice_events")
        if "event_type" in columns:
            op.drop_column("voice_events", "event_type")
        if "schema_version" in columns:
            op.drop_column("voice_events", "schema_version")
