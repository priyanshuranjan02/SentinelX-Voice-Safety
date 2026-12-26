"""Index durable delivery outcomes without changing historical records."""

from alembic import op

revision = "0015_delivery_lookup"
down_revision = "0014_operator_sessions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_dead_letter_event_error", "consumer_dead_letters", ["event_id", "error_class"])


def downgrade() -> None:
    op.drop_index("ix_dead_letter_event_error", table_name="consumer_dead_letters")
