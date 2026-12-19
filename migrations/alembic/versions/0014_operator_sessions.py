"""Add encrypted server-side operator sessions for the WorkOS BFF flow."""

from alembic import op
import sqlalchemy as sa

revision = "0014_operator_sessions"
down_revision = "0013_access_event_update_guard"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "operator_sessions",
        sa.Column("session_id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("cookie_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("subject", sa.String(512), nullable=False),
        sa.Column("workos_session_id", sa.String(128), nullable=False),
        sa.Column("access_token_encrypted", sa.Text(), nullable=False),
        sa.Column("refresh_token_encrypted", sa.Text(), nullable=False),
        sa.Column("csrf_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("length(cookie_hash) = 64", name="ck_operator_sessions_cookie_hash"),
        sa.CheckConstraint("length(csrf_hash) = 64", name="ck_operator_sessions_csrf_hash"),
    )
    op.create_index("ix_operator_sessions_expiry", "operator_sessions", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_operator_sessions_expiry", table_name="operator_sessions")
    op.drop_table("operator_sessions")
