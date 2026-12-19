"""Prevent updates to append-only operator access events."""

from alembic import op

revision = "0013_access_event_update_guard"
down_revision = "0012_incident_persistence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """CREATE FUNCTION guard_operator_access_events_no_update() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'operator_access_events history cannot be updated';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER trg_operator_access_events_no_update "
        "BEFORE UPDATE ON operator_access_events FOR EACH ROW "
        "EXECUTE FUNCTION guard_operator_access_events_no_update()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER trg_operator_access_events_no_update ON operator_access_events")
    op.execute("DROP FUNCTION guard_operator_access_events_no_update()")
