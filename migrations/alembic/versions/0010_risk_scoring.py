"""Add versioned risk models, immutable score snapshots, and durable scoring jobs.

Revision ID: 0010_risk_scoring
Revises: 0009_finding_cases
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0010_risk_scoring"
down_revision = "0009_finding_cases"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "risk_model_versions",
        sa.Column("model_scope", sa.String(16), nullable=False),
        sa.Column("model_scope_id", sa.String(128), nullable=False),
        sa.Column("model_id", sa.String(128), nullable=False),
        sa.Column("model_version", sa.Integer(), nullable=False),
        sa.Column("scoring_contract_version", sa.Integer(), nullable=False),
        sa.Column("definition", postgresql.JSONB(), nullable=False),
        sa.Column("definition_fingerprint", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("model_scope", "model_scope_id", "model_id", "model_version",
                                name="pk_risk_model_versions"),
        sa.UniqueConstraint("definition_fingerprint", name="uq_risk_model_definition_fingerprint"),
        sa.CheckConstraint("model_scope IN ('platform', 'tenant')", name="ck_risk_model_scope"),
        sa.CheckConstraint(
            "(model_scope = 'platform' AND model_scope_id = 'platform') OR "
            "(model_scope = 'tenant' AND model_scope_id <> 'platform')", name="ck_risk_model_scope_id"),
        sa.CheckConstraint("model_version >= 1", name="ck_risk_model_version_positive"),
        sa.CheckConstraint("scoring_contract_version >= 1", name="ck_risk_contract_version_positive"),
        sa.CheckConstraint("length(btrim(model_scope_id)) > 0", name="ck_risk_model_scope_id_nonblank"),
    )
    op.create_table(
        "risk_model_approval_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("model_scope", sa.String(16), nullable=False),
        sa.Column("model_scope_id", sa.String(128), nullable=False),
        sa.Column("model_id", sa.String(128), nullable=False),
        sa.Column("model_version", sa.Integer(), nullable=False),
        sa.Column("event_sequence", sa.Integer(), nullable=False),
        sa.Column("event_type", sa.String(16), nullable=False),
        sa.Column("actor_id", sa.String(128), nullable=False),
        sa.Column("approval_reference", sa.String(256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(
            ["model_scope", "model_scope_id", "model_id", "model_version"],
            ["risk_model_versions.model_scope", "risk_model_versions.model_scope_id",
             "risk_model_versions.model_id", "risk_model_versions.model_version"],
            name="fk_risk_model_approval_version", ondelete="RESTRICT"),
        sa.UniqueConstraint("id", "model_scope", "model_scope_id", "model_id", "model_version",
                            name="uq_risk_approval_scoped_identity"),
        sa.UniqueConstraint("model_scope", "model_scope_id", "model_id", "model_version", "event_sequence",
                            name="uq_risk_approval_event_sequence"),
        sa.CheckConstraint("event_type IN ('approved', 'revoked')", name="ck_risk_approval_event_type"),
        sa.CheckConstraint("event_sequence >= 1", name="ck_risk_approval_event_sequence"),
    )
    op.create_table(
        "risk_score_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("occurrence_id", sa.String(64), nullable=True),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.Column("model_scope", sa.String(16), nullable=False),
        sa.Column("model_scope_id", sa.String(128), nullable=False),
        sa.Column("model_id", sa.String(128), nullable=False),
        sa.Column("model_version", sa.Integer(), nullable=False),
        sa.Column("approval_event_id", sa.Integer(), nullable=False),
        sa.Column("finding_tier", sa.String(32), nullable=True),
        sa.Column("scoring_status", sa.String(16), nullable=True),
        sa.Column("score", sa.Integer(), nullable=True),
        sa.Column("score_band", sa.String(16), nullable=True),
        sa.Column("tier_scoring_status", sa.String(16), nullable=True),
        sa.Column("active_priority_status", sa.String(32), nullable=True),
        sa.Column("selected_priority_tier", sa.String(32), nullable=True),
        sa.Column("selected_priority_score", sa.Integer(), nullable=True),
        sa.Column("evidence_integrity_status", sa.String(16), nullable=True),
        sa.Column("review_required", sa.Boolean(), nullable=False),
        sa.Column("requires_integrity_review", sa.Boolean(), nullable=False),
        sa.Column("review_classifications", postgresql.JSONB(), server_default="[]", nullable=False),
        sa.Column("reason_codes", postgresql.JSONB(), server_default="[]", nullable=False),
        sa.Column("dimension_breakdown", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("tier_breakdown", postgresql.JSONB(), nullable=True),
        sa.Column("integrity_breakdown", postgresql.JSONB(), nullable=True),
        sa.Column("input_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("input_fingerprint", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_risk_snapshots_tenant_id"),
        sa.ForeignKeyConstraint(["tenant_id", "occurrence_id"],
                                ["finding_occurrences.tenant_id", "finding_occurrences.occurrence_id"],
                                name="fk_risk_snapshot_occurrence", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
                                name="fk_risk_snapshot_case", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["model_scope", "model_scope_id", "model_id", "model_version"],
                                ["risk_model_versions.model_scope", "risk_model_versions.model_scope_id",
                                 "risk_model_versions.model_id", "risk_model_versions.model_version"],
                                name="fk_risk_snapshot_model", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["approval_event_id", "model_scope", "model_scope_id", "model_id",
                                 "model_version"],
                                ["risk_model_approval_events.id", "risk_model_approval_events.model_scope",
                                 "risk_model_approval_events.model_scope_id", "risk_model_approval_events.model_id",
                                 "risk_model_approval_events.model_version"],
                                name="fk_risk_snapshot_pinned_approval", ondelete="RESTRICT"),
        sa.CheckConstraint("(occurrence_id IS NOT NULL) <> (case_id IS NOT NULL)",
                           name="ck_risk_snapshot_one_target"),
        sa.CheckConstraint("(model_scope = 'platform' AND model_scope_id = 'platform') OR "
                           "(model_scope = 'tenant' AND model_scope_id = tenant_id)",
                           name="ck_risk_snapshot_tenant_model_scope"),
        sa.CheckConstraint("scoring_status IS NULL OR scoring_status IN ('scored', 'unscored')",
                           name="ck_risk_snapshot_scoring_status"),
        sa.CheckConstraint("score IS NULL OR score BETWEEN 0 AND 100", name="ck_risk_snapshot_score_range"),
        sa.CheckConstraint("score_band IS NULL OR (scoring_status = 'scored' AND "
                           "score_band IN ('low', 'medium', 'high', 'critical'))",
                           name="ck_risk_snapshot_score_band"),
        sa.CheckConstraint("evidence_integrity_status IS NULL OR evidence_integrity_status IN "
                           "('verified', 'quarantined', 'not_present')", name="ck_risk_snapshot_integrity"),
        sa.CheckConstraint("finding_tier IS NULL OR finding_tier IN "
                           "('confirmed_violation', 'unresolved_evidence')", name="ck_risk_snapshot_tier"),
        sa.CheckConstraint("selected_priority_tier IS NULL OR selected_priority_tier IN "
                           "('confirmed_violation', 'unresolved_evidence')",
                           name="ck_risk_snapshot_selected_tier"),
        sa.CheckConstraint("tier_scoring_status IS NULL OR tier_scoring_status IN "
                           "('complete', 'partial', 'unscored')", name="ck_risk_snapshot_tier_status"),
        sa.CheckConstraint("active_priority_status IS NULL OR active_priority_status IN "
                           "('selected', 'awaiting_ordering_policy', 'unscored_review', 'inactive_resolved')",
                           name="ck_risk_snapshot_priority_status"),
        sa.CheckConstraint("(occurrence_id IS NOT NULL AND case_id IS NULL AND finding_tier IS NOT NULL "
                           "AND scoring_status IS NOT NULL AND tier_scoring_status IS NULL "
                           "AND active_priority_status IS NULL AND tier_breakdown IS NULL "
                           "AND integrity_breakdown IS NULL) OR "
                           "(occurrence_id IS NULL AND case_id IS NOT NULL AND finding_tier IS NULL "
                           "AND scoring_status IS NULL AND score IS NULL AND score_band IS NULL "
                           "AND tier_scoring_status IS NOT NULL AND active_priority_status IS NOT NULL "
                           "AND tier_breakdown IS NOT NULL AND integrity_breakdown IS NOT NULL)",
                           name="ck_risk_snapshot_target_shape"),
        sa.CheckConstraint("(scoring_status = 'scored' AND score IS NOT NULL) OR "
                           "(scoring_status = 'unscored' AND score IS NULL AND score_band IS NULL) OR "
                           "(scoring_status IS NULL AND occurrence_id IS NULL)",
                           name="ck_risk_snapshot_score_consistency"),
        sa.CheckConstraint("(active_priority_status = 'selected' AND selected_priority_tier IS NOT NULL "
                           "AND selected_priority_score BETWEEN 0 AND 100) OR "
                           "(active_priority_status IS DISTINCT FROM 'selected' "
                           "AND selected_priority_tier IS NULL AND selected_priority_score IS NULL)",
                           name="ck_risk_snapshot_selected_priority"),
    )
    op.create_index("uq_risk_snapshot_occurrence_model", "risk_score_snapshots",
                    ["tenant_id", "occurrence_id", "model_scope", "model_scope_id", "model_id", "model_version"],
                    unique=True, postgresql_where=sa.text("occurrence_id IS NOT NULL"))
    op.create_index("uq_risk_snapshot_case_fingerprint", "risk_score_snapshots",
                    ["tenant_id", "case_id", "model_scope", "model_scope_id", "model_id", "model_version",
                     "input_fingerprint"], unique=True, postgresql_where=sa.text("case_id IS NOT NULL"))
    op.create_index("ix_risk_snapshot_tenant_case_created", "risk_score_snapshots",
                    ["tenant_id", "case_id", "created_at"])

    op.create_table(
        "risk_generation_jobs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("occurrence_id", sa.String(64), nullable=True),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.Column("model_scope", sa.String(16), nullable=False),
        sa.Column("model_scope_id", sa.String(128), nullable=False),
        sa.Column("model_id", sa.String(128), nullable=False),
        sa.Column("model_version", sa.Integer(), nullable=False),
        sa.Column("resolved_model_scope", sa.String(16), nullable=True),
        sa.Column("resolved_model_scope_id", sa.String(128), nullable=True),
        sa.Column("resolved_model_id", sa.String(128), nullable=True),
        sa.Column("resolved_model_version", sa.Integer(), nullable=True),
        sa.Column("approval_event_id", sa.Integer(), nullable=True),
        sa.Column("input_fingerprint", sa.String(64), nullable=False),
        sa.Column("status", sa.String(24), server_default="pending", nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error_code", sa.String(64), nullable=True),
        sa.Column("last_error_metadata", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id", "occurrence_id"],
                                ["finding_occurrences.tenant_id", "finding_occurrences.occurrence_id"],
                                name="fk_risk_job_occurrence", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
                                name="fk_risk_job_case", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["resolved_model_scope", "resolved_model_scope_id", "resolved_model_id",
                                 "resolved_model_version"],
                                ["risk_model_versions.model_scope", "risk_model_versions.model_scope_id",
                                 "risk_model_versions.model_id", "risk_model_versions.model_version"],
                                name="fk_risk_job_resolved_model", ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["approval_event_id", "model_scope", "model_scope_id", "model_id",
                                 "model_version"],
                                ["risk_model_approval_events.id", "risk_model_approval_events.model_scope",
                                 "risk_model_approval_events.model_scope_id", "risk_model_approval_events.model_id",
                                 "risk_model_approval_events.model_version"],
                                name="fk_risk_job_pinned_approval", ondelete="RESTRICT"),
        sa.CheckConstraint("(occurrence_id IS NOT NULL) <> (case_id IS NOT NULL)", name="ck_risk_job_one_target"),
        sa.CheckConstraint("(model_scope = 'platform' AND model_scope_id = 'platform') OR "
                           "(model_scope = 'tenant' AND model_scope_id = tenant_id)",
                           name="ck_risk_job_model_tenant_scope"),
        sa.CheckConstraint("(resolved_model_scope IS NULL AND resolved_model_scope_id IS NULL AND "
                           "resolved_model_id IS NULL AND resolved_model_version IS NULL) OR "
                           "(resolved_model_scope = model_scope AND resolved_model_scope_id = model_scope_id AND "
                           "resolved_model_id = model_id AND resolved_model_version = model_version)",
                           name="ck_risk_job_model_resolution_shape"),
        sa.CheckConstraint("status IN ('pending', 'completed', 'unscored', 'mapping_review', 'failed')",
                           name="ck_risk_job_status"),
        sa.CheckConstraint("attempt_count >= 0", name="ck_risk_job_attempt_count"),
    )
    op.create_index("uq_risk_job_occurrence_idempotency", "risk_generation_jobs",
                    ["tenant_id", "occurrence_id", "model_scope", "model_scope_id", "model_id", "model_version",
                     "input_fingerprint"], unique=True, postgresql_where=sa.text("occurrence_id IS NOT NULL"))
    op.create_index("uq_risk_job_case_idempotency", "risk_generation_jobs",
                    ["tenant_id", "case_id", "model_scope", "model_scope_id", "model_id", "model_version",
                     "input_fingerprint"], unique=True, postgresql_where=sa.text("case_id IS NOT NULL"))
    op.create_index("ix_risk_job_pending", "risk_generation_jobs", ["id"],
                    postgresql_where=sa.text("status = 'pending'"))
    op.create_index("ix_risk_job_diagnostics", "risk_generation_jobs", ["tenant_id", "status", "created_at"])

    op.execute("CREATE FUNCTION sentinelx_reject_risk_history_mutation() RETURNS trigger "
               "LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'risk model and score history are append-only' "
               "USING ERRCODE='check_violation'; END $$")
    for table, trigger in (
        ("risk_model_versions", "trg_risk_model_versions_append_only"),
        ("risk_model_approval_events", "trg_risk_model_approval_events_append_only"),
        ("risk_score_snapshots", "trg_risk_score_snapshots_append_only"),
    ):
        op.execute(f"CREATE TRIGGER {trigger} BEFORE UPDATE OR DELETE ON {table} "
                   "FOR EACH ROW EXECUTE FUNCTION sentinelx_reject_risk_history_mutation()")


def downgrade() -> None:
    raise RuntimeError(
        "Risk scoring migration is forward-only because model approvals and score history are append-only; "
        "restore from backup rather than deleting risk history"
    )
