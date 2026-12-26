"""Record the accepted WorkOS method and local auth policy version."""

from alembic import op
import sqlalchemy as sa

revision = "0017_operator_auth_policy"
down_revision = "0016_voice_events_append_only"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # No defaults or backfill: existing rows were not checked under this policy.
    op.add_column(
        "operator_sessions",
        sa.Column("authentication_method", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "operator_sessions",
        sa.Column("auth_policy_version", sa.String(length=64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("operator_sessions", "auth_policy_version")
    op.drop_column("operator_sessions", "authentication_method")
