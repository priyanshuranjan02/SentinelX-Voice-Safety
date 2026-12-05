"""Add tenant/agent scoped producer credentials and authenticated provenance.

Revision ID: 0007_producer_authentication
Revises: 0006_structured_fact_ingestion
"""
from alembic import op
import sqlalchemy as sa

revision = "0007_producer_authentication"
down_revision = "0006_structured_fact_ingestion"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "producer_credentials",
        sa.Column("credential_id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("agent_id", sa.String(128), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("secret_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint(
            "credential_id", "tenant_id", "agent_id",
            name="uq_producer_credentials_identity_scope",
        ),
        sa.CheckConstraint("credential_id ~ '^pc_[a-f0-9]{32}$'",
                           name="ck_producer_credentials_id_format"),
        sa.CheckConstraint("secret_hash ~ '^[a-f0-9]{64}$'",
                           name="ck_producer_credentials_hash_format"),
        sa.CheckConstraint("length(btrim(tenant_id)) > 0", name="ck_producer_credentials_tenant_nonblank"),
        sa.CheckConstraint("length(btrim(agent_id)) > 0", name="ck_producer_credentials_agent_nonblank"),
        sa.CheckConstraint("length(btrim(name)) > 0", name="ck_producer_credentials_name_nonblank"),
        sa.CheckConstraint("expires_at IS NULL OR expires_at > created_at",
                           name="ck_producer_credentials_expiration"),
    )
    op.create_index(
        "ix_producer_credentials_scope", "producer_credentials", ["tenant_id", "agent_id"]
    )
    op.execute(
        "CREATE FUNCTION sentinelx_protect_producer_credential() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "IF TG_OP = 'DELETE' THEN "
        "RAISE EXCEPTION 'producer credentials are retained; revoke instead' USING ERRCODE='check_violation'; "
        "END IF; "
        "IF ROW(NEW.credential_id, NEW.tenant_id, NEW.agent_id, NEW.name, NEW.secret_hash, "
        "NEW.created_at, NEW.expires_at) IS DISTINCT FROM ROW(OLD.credential_id, OLD.tenant_id, "
        "OLD.agent_id, OLD.name, OLD.secret_hash, OLD.created_at, OLD.expires_at) THEN "
        "RAISE EXCEPTION 'producer credential identity is immutable' USING ERRCODE='check_violation'; "
        "END IF; "
        "IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN "
        "RAISE EXCEPTION 'producer credential revocation is permanent' USING ERRCODE='check_violation'; "
        "END IF; "
        "IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND NEW.revoked_at < OLD.created_at THEN "
        "RAISE EXCEPTION 'invalid credential revocation timestamp' USING ERRCODE='check_violation'; "
        "END IF; "
        "RETURN NEW; END $$"
    )
    op.execute(
        "CREATE TRIGGER trg_producer_credentials_lifecycle BEFORE UPDATE OR DELETE "
        "ON producer_credentials FOR EACH ROW EXECUTE FUNCTION sentinelx_protect_producer_credential()"
    )

    op.add_column("structured_facts", sa.Column("producer_credential_id", sa.String(64), nullable=True))
    op.add_column("structured_facts", sa.Column("authenticated_tenant_id", sa.String(128), nullable=True))
    op.add_column("structured_facts", sa.Column("authenticated_agent_id", sa.String(128), nullable=True))
    op.drop_constraint("ck_structured_facts_provenance", "structured_facts", type_="check")
    op.create_check_constraint(
        "ck_structured_facts_provenance",
        "structured_facts",
        "(provenance_status = 'unverified_producer_claim' AND producer_credential_id IS NULL "
        "AND authenticated_tenant_id IS NULL AND authenticated_agent_id IS NULL) OR "
        "(provenance_status = 'authenticated_producer_claim' AND producer_credential_id IS NOT NULL "
        "AND authenticated_tenant_id = tenant_id AND authenticated_agent_id = agent_id)",
    )
    op.create_foreign_key(
        "fk_structured_facts_producer_credential",
        "structured_facts", "producer_credentials",
        ["producer_credential_id", "authenticated_tenant_id", "authenticated_agent_id"],
        ["credential_id", "tenant_id", "agent_id"], ondelete="RESTRICT",
    )
    op.create_index(
        "ix_structured_facts_producer_credential",
        "structured_facts", ["producer_credential_id"],
    )


def downgrade() -> None:
    raise RuntimeError(
        "Producer authentication history is forward-only; restore from backup rather than removing provenance"
    )
