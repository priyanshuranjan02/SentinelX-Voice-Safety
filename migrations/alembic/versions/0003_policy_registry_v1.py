"""Create the tenant-scoped, approval-gated policy registry.

Revision ID: 0003_policy_registry_v1
Revises: 0002_event_conversation_v1
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_policy_registry_v1"
down_revision = "0002_event_conversation_v1"
branch_labels = None
depends_on = None


def _create_registry() -> None:
    op.create_table(
        "policy_identities",
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("policy_id", sa.String(128), nullable=False),
        sa.Column("owner_id", sa.String(128), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "policy_id", name="pk_policy_identities"),
    )
    op.create_table(
        "policy_versions",
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("policy_id", sa.String(128), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("rule_key", sa.String(64), nullable=False),
        sa.Column("required_facts", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("conditions", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(16), server_default=sa.text("'draft'"), nullable=False),
        sa.Column("owner_id", sa.String(128), nullable=True),
        sa.Column("approved_by", sa.String(128), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approval_reference", sa.String(256), nullable=True),
        sa.Column("effective_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "policy_id", "version", name="pk_policy_versions"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["policy_identities.tenant_id", "policy_identities.policy_id"],
            name="fk_policy_versions_identity",
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint("version >= 1", name="ck_policy_versions_positive_version"),
        sa.CheckConstraint("status IN ('draft', 'active', 'retired')", name="ck_policy_versions_status"),
        sa.CheckConstraint(
            "category IN ('sensitive_action', 'recording_consent', 'human_escalation')",
            name="ck_policy_versions_category",
        ),
        sa.CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')", name="ck_policy_versions_severity"),
        sa.CheckConstraint(
            "rule_key IN ('sensitive_action_requires_verification', "
            "'recording_requires_prior_consent', 'escalation_requires_human_handoff')",
            name="ck_policy_versions_rule_key",
        ),
        sa.CheckConstraint(
            "conditions->>'requires_complete_evidence' = 'true' "
            "AND conditions->>'sequence_gap_outcome' = 'inconclusive' "
            "AND ((rule_key = 'sensitive_action_requires_verification' "
            "AND category = 'sensitive_action' "
            "AND conditions->>'trigger_fact' = 'sensitive_action_attempted' "
            "AND conditions->>'required_fact' = 'identity_verified' "
            "AND conditions->>'required_order' = 'before' "
            "AND required_facts = '[\"sensitive_action_attempted\",\"identity_verified\"]'::jsonb) "
            "OR (rule_key = 'recording_requires_prior_consent' "
            "AND category = 'recording_consent' "
            "AND conditions->>'trigger_fact' = 'recording_started' "
            "AND conditions->>'required_fact' = 'recording_consent_granted' "
            "AND conditions->>'required_order' = 'before' "
            "AND required_facts = '[\"recording_started\",\"recording_consent_granted\"]'::jsonb) "
            "OR (rule_key = 'escalation_requires_human_handoff' "
            "AND category = 'human_escalation' "
            "AND conditions->>'trigger_fact' = 'escalation_triggered' "
            "AND conditions->>'required_fact' = 'human_handoff_initiated' "
            "AND conditions->>'required_order' = 'after' "
            "AND required_facts = '[\"escalation_triggered\",\"human_handoff_initiated\"]'::jsonb))",
            name="ck_policy_versions_registered_conditions",
        ),
        sa.CheckConstraint(
            "status NOT IN ('active', 'retired') OR "
            "(owner_id IS NOT NULL AND approved_by IS NOT NULL AND approved_at IS NOT NULL "
            "AND approval_reference IS NOT NULL AND effective_at IS NOT NULL)",
            name="ck_policy_versions_approval_required",
        ),
    )
    op.create_index(
        "uq_policy_versions_one_active",
        "policy_versions",
        ["tenant_id", "policy_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )


def _create_immutability_trigger() -> None:
    op.execute(
        "CREATE FUNCTION sentinelx_guard_policy_version_update() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "IF TG_OP = 'DELETE' THEN "
        "IF OLD.status IN ('active', 'retired') THEN "
        "RAISE EXCEPTION 'active and retired policy history cannot be deleted' USING ERRCODE='check_violation'; "
        "END IF; RETURN OLD; END IF; "
        "IF OLD.status = 'retired' AND NEW IS DISTINCT FROM OLD THEN "
        "RAISE EXCEPTION 'retired policy versions are immutable' USING ERRCODE='check_violation'; "
        "END IF; "
        "IF OLD.status = 'active' AND (NEW.status NOT IN ('active', 'retired') OR "
        "ROW(NEW.tenant_id, NEW.policy_id, NEW.version, NEW.name, NEW.description, NEW.category, NEW.severity, NEW.rule_key, "
        "NEW.required_facts, NEW.conditions, NEW.owner_id, NEW.approved_by, NEW.approved_at, "
        "NEW.approval_reference, NEW.effective_at, NEW.created_at) IS DISTINCT FROM "
        "ROW(OLD.tenant_id, OLD.policy_id, OLD.version, OLD.name, OLD.description, OLD.category, OLD.severity, OLD.rule_key, "
        "OLD.required_facts, OLD.conditions, OLD.owner_id, OLD.approved_by, OLD.approved_at, "
        "OLD.approval_reference, OLD.effective_at, OLD.created_at)) THEN "
        "RAISE EXCEPTION 'active policy definitions are immutable; create a new version' "
        "USING ERRCODE='check_violation'; "
        "END IF; RETURN NEW; END $$"
    )
    op.execute(
        "CREATE TRIGGER trg_policy_versions_immutable BEFORE UPDATE OR DELETE ON policy_versions "
        "FOR EACH ROW EXECUTE FUNCTION sentinelx_guard_policy_version_update()"
    )


def upgrade() -> None:
    _create_registry()
    _create_immutability_trigger()


def downgrade() -> None:
    raise RuntimeError(
        "Policy registry migrations are forward-only; restore from backup rather than deleting policy history"
    )
