"""Protect the canonical events used for evaluation and outbox recovery."""

from alembic import op

revision = "0016_voice_events_append_only"
down_revision = "0015_delivery_lookup"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The validated migrator creates and owns the function in the migration schema.
    op.execute(
        "CREATE FUNCTION sentinelx_reject_voice_event_mutation() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'voice events are append-only' USING ERRCODE='check_violation'; "
        "END $$"
    )
    op.execute(
        "CREATE TRIGGER trg_voice_events_append_only BEFORE UPDATE OR DELETE ON voice_events "
        "FOR EACH ROW EXECUTE FUNCTION sentinelx_reject_voice_event_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER trg_voice_events_append_only ON voice_events")
    op.execute("DROP FUNCTION sentinelx_reject_voice_event_mutation()")
