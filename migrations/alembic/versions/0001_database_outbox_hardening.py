"""Create or upgrade SentinelX persistence schema.

Revision ID: 0001_database_outbox_hardening
Revises:
"""
from alembic import op
from alembic import context
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_database_outbox_hardening"
down_revision = None
branch_labels = None
depends_on = None


def _inspector():
    return sa.inspect(op.get_bind())


def _table_exists(name: str) -> bool:
    return _inspector().has_table(name)


def _columns(table: str) -> set[str]:
    return {column["name"] for column in _inspector().get_columns(table)}


def _preflight_duplicates() -> None:
    bind = op.get_bind()
    if _table_exists("voice_events"):
        duplicate = bind.execute(
            sa.text(
                "SELECT tenant_id, conversation_id, sequence_no, count(*) AS n "
                "FROM voice_events GROUP BY tenant_id, conversation_id, sequence_no "
                "HAVING count(*) > 1 LIMIT 1"
            )
        ).first()
        if duplicate:
            raise RuntimeError(
                "Cannot add conversation sequence uniqueness: duplicate exists for "
                f"tenant={duplicate.tenant_id}, conversation={duplicate.conversation_id}, "
                f"sequence_no={duplicate.sequence_no}. Resolve duplicates, then rerun migration."
            )
        duplicate_id = bind.execute(
            sa.text("SELECT event_id FROM voice_events GROUP BY event_id HAVING count(*) > 1 LIMIT 1")
        ).first()
        if duplicate_id:
            raise RuntimeError(f"Cannot add event ID uniqueness: duplicate event_id={duplicate_id.event_id}")
    if _table_exists("outbox_records"):
        duplicate_outbox_id = bind.execute(
            sa.text("SELECT event_id FROM outbox_records GROUP BY event_id HAVING count(*) > 1 LIMIT 1")
        ).first()
        if duplicate_outbox_id:
            raise RuntimeError(f"Cannot add outbox uniqueness: duplicate event_id={duplicate_outbox_id.event_id}")


def upgrade() -> None:
    if context.is_offline_mode():
        # Offline SQL generation has no catalog access for schema introspection or
        # duplicate preflight. Generate the canonical fresh-database bootstrap SQL;
        # populated upgrades must run online through Alembic.
        op.create_table(
            "voice_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("event_id", sa.String(128), nullable=False),
            sa.Column("tenant_id", sa.String(128), nullable=False),
            sa.Column("conversation_id", sa.String(128), nullable=False),
            sa.Column("agent_id", sa.String(128), nullable=False),
            sa.Column("sequence_no", sa.Integer(), nullable=False),
            sa.Column("speaker", sa.String(16), nullable=False),
            sa.Column("text", sa.Text(), nullable=False),
            sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("event_id", name="uq_voice_events_event_id"),
            sa.UniqueConstraint(
                "tenant_id", "conversation_id", "sequence_no",
                name="uq_voice_events_conversation_sequence",
            ),
        )
        for column in ("tenant_id", "conversation_id", "agent_id"):
            op.create_index(f"ix_voice_events_{column}", "voice_events", [column])
        op.create_table(
            "outbox_records",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("event_id", sa.String(128), nullable=False, unique=True),
            sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
            sa.Column("claim_token", sa.String(36), nullable=True),
            sa.Column("claimed_until", sa.DateTime(timezone=True), nullable=True),
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("expired_claim_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_error", sa.Text(), nullable=True),
        )
        for name, columns, predicate in (
            ("ix_outbox_pending_id", ["id"], "status = 'pending'"),
            ("ix_outbox_claimed_deadline_id", ["claimed_until", "id"], "status = 'claimed'"),
            ("ix_outbox_failed_id", ["id"], "status = 'failed'"),
            ("ix_outbox_published_at_id", ["published_at", "id"], "status = 'published'"),
        ):
            op.create_index(name, "outbox_records", columns, postgresql_where=sa.text(predicate))
        return

    # PostgreSQL DDL is transactional. Run all data checks before schema changes so a
    # detected duplicate fails cleanly without partial modifications.
    _preflight_duplicates()
    bind = op.get_bind()

    if not _table_exists("voice_events"):
        op.create_table(
            "voice_events",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("event_id", sa.String(128), nullable=False),
            sa.Column("tenant_id", sa.String(128), nullable=False),
            sa.Column("conversation_id", sa.String(128), nullable=False),
            sa.Column("agent_id", sa.String(128), nullable=False),
            sa.Column("sequence_no", sa.Integer(), nullable=False),
            sa.Column("speaker", sa.String(16), nullable=False),
            sa.Column("text", sa.Text(), nullable=False),
            sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("event_id", name="uq_voice_events_event_id"),
            sa.UniqueConstraint(
                "tenant_id", "conversation_id", "sequence_no",
                name="uq_voice_events_conversation_sequence",
            ),
        )
    else:
        unique_columns = {
            tuple(item["column_names"]) for item in _inspector().get_unique_constraints("voice_events")
        }
        if ("event_id",) not in unique_columns:
            op.create_unique_constraint("uq_voice_events_event_id", "voice_events", ["event_id"])
        if ("tenant_id", "conversation_id", "sequence_no") not in unique_columns:
            op.create_unique_constraint(
                "uq_voice_events_conversation_sequence",
                "voice_events",
                ["tenant_id", "conversation_id", "sequence_no"],
            )

    voice_indexes = {item["name"] for item in _inspector().get_indexes("voice_events")}
    for column in ("tenant_id", "conversation_id", "agent_id"):
        index_name = f"ix_voice_events_{column}"
        if index_name not in voice_indexes:
            op.create_index(index_name, "voice_events", [column])

    if not _table_exists("outbox_records"):
        op.create_table(
            "outbox_records",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("event_id", sa.String(128), nullable=False, unique=True),
            sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
            sa.Column("claim_token", sa.String(36), nullable=True),
            sa.Column("claimed_until", sa.DateTime(timezone=True), nullable=True),
            sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("expired_claim_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("last_error", sa.Text(), nullable=True),
        )
    else:
        existing = _columns("outbox_records")
        additions = (
            ("status", sa.String(16), sa.text("'pending'")),
            ("claim_token", sa.String(36), None),
            ("claimed_until", sa.DateTime(timezone=True), None),
            ("attempt_count", sa.Integer(), sa.text("0")),
            ("expired_claim_count", sa.Integer(), sa.text("0")),
            ("last_error", sa.Text(), None),
        )
        for name, type_, default in additions:
            if name not in existing:
                op.add_column(
                    "outbox_records",
                    sa.Column(name, type_, nullable=(name not in {"status", "attempt_count", "expired_claim_count"}), server_default=default),
                )
        bind.execute(
            sa.text(
                "UPDATE outbox_records SET status='published' "
                "WHERE published_at IS NOT NULL AND status='pending'"
            )
        )
        # Legacy attempt_count included claims and could dead-letter healthy events.
        # Reset undelivered claims/counters; at-least-once replay may produce duplicates.
        bind.execute(
            sa.text(
                "UPDATE outbox_records SET status='pending', claim_token=NULL, claimed_until=NULL, "
                "attempt_count=0, expired_claim_count=0 WHERE status='claimed'"
            )
        )
        bind.execute(
            sa.text("UPDATE outbox_records SET attempt_count=0 WHERE status='pending'")
        )
        unique_constraints = {
            tuple(item["column_names"]) for item in _inspector().get_unique_constraints("outbox_records")
        }
        unique_event_indexes = {
            tuple(item["column_names"])
            for item in _inspector().get_indexes("outbox_records")
            if item.get("unique")
        }
        if ("event_id",) not in unique_constraints | unique_event_indexes:
            op.create_unique_constraint("uq_outbox_records_event_id", "outbox_records", ["event_id"])

    # Drop the broad status/claimable indexes from earlier scaffold revisions. Partial
    # indexes match the pending and expired-claim query branches and keep failure history out.
    index_names = {item["name"] for item in _inspector().get_indexes("outbox_records")}
    for obsolete in ("ix_outbox_claimable", "ix_outbox_records_status"):
        if obsolete in index_names:
            op.drop_index(obsolete, table_name="outbox_records")
    event_index = next(
        (item for item in _inspector().get_indexes("outbox_records") if item["name"] == "ix_outbox_records_event_id"),
        None,
    )
    if event_index and not event_index.get("unique"):
        op.drop_index("ix_outbox_records_event_id", table_name="outbox_records")
    index_specs = (
        ("ix_outbox_pending_id", ["id"], "status = 'pending'"),
        ("ix_outbox_claimed_deadline_id", ["claimed_until", "id"], "status = 'claimed'"),
        ("ix_outbox_failed_id", ["id"], "status = 'failed'"),
        ("ix_outbox_published_at_id", ["published_at", "id"], "status = 'published'"),
    )
    current_indexes = {item["name"] for item in _inspector().get_indexes("outbox_records")}
    for name, columns, predicate in index_specs:
        if name not in current_indexes:
            op.create_index(
                name,
                "outbox_records",
                columns,
                postgresql_where=sa.text(predicate),
            )


def downgrade() -> None:
    raise RuntimeError("SentinelX schema migrations are forward-only; restore from backup to downgrade")
