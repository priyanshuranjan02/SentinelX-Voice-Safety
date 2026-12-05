"""Persist immutable finding occurrences and auditable case projections.

Revision ID: 0009_finding_cases
Revises: 0008_fact_evaluation_replay
"""
from alembic import context, op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0009_finding_cases"
down_revision = "0008_fact_evaluation_replay"
branch_labels = None
depends_on = None


def _preflight_source_rows() -> None:
    bind = op.get_bind()
    invalid_event = bind.execute(sa.text(
        "SELECT r.id FROM evaluation_runs r LEFT JOIN voice_events v "
        "ON (v.tenant_id, v.conversation_id, v.event_id) = "
        "(r.tenant_id, r.conversation_id, r.event_id) WHERE v.event_id IS NULL LIMIT 1"
    )).first()
    if invalid_event:
        raise RuntimeError(
            "Cannot add tenant-safe finding source constraints: evaluation run "
            f"{invalid_event.id} has no matching tenant/conversation event"
        )
    invalid_policy = bind.execute(sa.text(
        "SELECT r.id FROM evaluation_runs r LEFT JOIN policy_versions p "
        "ON (p.tenant_id, p.policy_id, p.version) = "
        "(r.tenant_id, r.policy_id, r.policy_version) WHERE p.version IS NULL LIMIT 1"
    )).first()
    if invalid_policy:
        raise RuntimeError(
            "Cannot add tenant-safe finding source constraints: evaluation run "
            f"{invalid_policy.id} references a missing tenant policy version"
        )


def upgrade() -> None:
    if not context.is_offline_mode():
        _preflight_source_rows()

    # These unique keys let downstream rows prove source ownership in the database.
    op.create_unique_constraint("uq_evaluation_runs_tenant_id", "evaluation_runs", ["tenant_id", "id"])
    op.create_unique_constraint(
        "uq_evaluation_runs_finding_source", "evaluation_runs",
        ["tenant_id", "id", "conversation_id", "policy_id", "policy_version"],
    )
    op.create_foreign_key(
        "fk_evaluation_runs_scoped_event", "evaluation_runs", "voice_events",
        ["tenant_id", "conversation_id", "event_id"],
        ["tenant_id", "conversation_id", "event_id"], ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_evaluation_runs_policy_version", "evaluation_runs", "policy_versions",
        ["tenant_id", "policy_id", "policy_version"],
        ["tenant_id", "policy_id", "version"], ondelete="RESTRICT",
    )
    op.create_unique_constraint(
        "uq_conversation_replays_tenant_id", "conversation_evaluation_replays",
        ["tenant_id", "replay_id"],
    )
    op.create_unique_constraint(
        "uq_conversation_replays_finding_source", "conversation_evaluation_replays",
        ["tenant_id", "replay_id", "conversation_id", "policy_id", "policy_version"],
    )

    op.create_table(
        "finding_cases",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("conversation_id", sa.String(128), nullable=False),
        sa.Column("policy_id", sa.String(128), nullable=False),
        sa.Column("finding_type", sa.String(40), nullable=False),
        sa.Column("status", sa.String(16), server_default=sa.text("'open'"), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("version", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "conversation_id", "policy_id", "finding_type",
            name="uq_finding_cases_correlation",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_finding_cases_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"], ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_finding_cases_conversation", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"], ["policy_identities.tenant_id", "policy_identities.policy_id"],
            name="fk_finding_cases_policy", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "finding_type IN ('policy_violation', 'unresolved_evidence')", name="ck_finding_cases_type"
        ),
        sa.CheckConstraint("status IN ('open', 'acknowledged', 'resolved')", name="ck_finding_cases_status"),
        sa.CheckConstraint("occurrence_count >= 0", name="ck_finding_cases_occurrence_count"),
        sa.CheckConstraint("version >= 0", name="ck_finding_cases_version"),
    )
    op.create_index("ix_finding_cases_tenant_status_updated", "finding_cases", ["tenant_id", "status", "updated_at"])
    op.create_index(
        "ix_finding_cases_tenant_conversation", "finding_cases", ["tenant_id", "conversation_id", "updated_at"]
    )

    op.create_table(
        "finding_occurrences",
        sa.Column("occurrence_id", sa.String(64), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("conversation_id", sa.String(128), nullable=False),
        sa.Column("policy_id", sa.String(128), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("finding_contract_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("finding_type", sa.String(40), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("reason_code", sa.String(64), nullable=True),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("source_key", sa.String(64), nullable=False),
        sa.Column("evaluation_run_id", sa.Integer(), nullable=True),
        sa.Column("replay_id", sa.String(64), nullable=True),
        sa.Column("evidence_references", postgresql.JSONB(), server_default="[]", nullable=False),
        sa.Column("evidence_integrity_status", sa.String(16), nullable=False),
        sa.Column("integrity_error_code", sa.String(64), nullable=True),
        sa.Column("integrity_metadata", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint(
            "tenant_id", "source_type", "source_key", "finding_contract_version", "finding_type",
            name="uq_finding_occurrences_source_type",
        ),
        sa.UniqueConstraint("tenant_id", "occurrence_id", name="uq_finding_occurrences_tenant_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_finding_occurrences_case", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "conversation_id"], ["conversations.tenant_id", "conversations.conversation_id"],
            name="fk_finding_occurrences_conversation", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id", "policy_version"],
            ["policy_versions.tenant_id", "policy_versions.policy_id", "policy_versions.version"],
            name="fk_finding_occurrences_policy", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "evaluation_run_id", "conversation_id", "policy_id", "policy_version"],
            ["evaluation_runs.tenant_id", "evaluation_runs.id", "evaluation_runs.conversation_id",
             "evaluation_runs.policy_id", "evaluation_runs.policy_version"],
            name="fk_finding_occurrences_evaluation_run", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "replay_id", "conversation_id", "policy_id", "policy_version"],
            ["conversation_evaluation_replays.tenant_id", "conversation_evaluation_replays.replay_id",
             "conversation_evaluation_replays.conversation_id", "conversation_evaluation_replays.policy_id",
             "conversation_evaluation_replays.policy_version"],
            name="fk_finding_occurrences_replay", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("finding_contract_version >= 1", name="ck_finding_occurrences_contract_version"),
        sa.CheckConstraint("policy_version >= 1", name="ck_finding_occurrences_policy_version"),
        sa.CheckConstraint("outcome IN ('violation', 'inconclusive')", name="ck_finding_occurrences_outcome"),
        sa.CheckConstraint(
            "finding_type IN ('policy_violation', 'unresolved_evidence')", name="ck_finding_occurrences_type"
        ),
        sa.CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')", name="ck_finding_occurrences_severity"),
        sa.CheckConstraint(
            "evidence_integrity_status IN ('verified', 'quarantined', 'not_present')",
            name="ck_finding_occurrences_evidence_integrity",
        ),
        sa.CheckConstraint(
            "(source_type = 'evaluation_run' AND evaluation_run_id IS NOT NULL AND replay_id IS NULL "
            "AND source_key = CAST(evaluation_run_id AS VARCHAR)) OR "
            "(source_type = 'conversation_replay' AND evaluation_run_id IS NULL AND replay_id IS NOT NULL "
            "AND source_key = replay_id)",
            name="ck_finding_occurrences_source_identity",
        ),
    )
    op.create_index(
        "ix_finding_occurrences_tenant_case_created", "finding_occurrences", ["tenant_id", "case_id", "created_at"]
    )
    op.create_index(
        "ix_finding_occurrences_tenant_source", "finding_occurrences", ["tenant_id", "source_type", "source_key"]
    )

    op.create_table(
        "finding_case_events",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("occurrence_id", sa.String(64), nullable=True),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("actor_id", sa.String(128), server_default=sa.text("'system'"), nullable=False),
        sa.Column("prior_status", sa.String(16), nullable=True),
        sa.Column("new_status", sa.String(16), nullable=True),
        sa.Column("event_metadata", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_finding_case_events_case", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "occurrence_id"], ["finding_occurrences.tenant_id", "finding_occurrences.occurrence_id"],
            name="fk_finding_case_events_occurrence", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "event_type IN ('case_created', 'occurrence_added', 'status_changed')",
            name="ck_finding_case_events_type",
        ),
    )
    op.create_index(
        "ix_finding_case_events_tenant_case_created", "finding_case_events", ["tenant_id", "case_id", "created_at"]
    )

    op.create_table(
        "finding_generation_jobs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("source_key", sa.String(64), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("evaluation_run_id", sa.Integer(), nullable=True),
        sa.Column("replay_id", sa.String(64), nullable=True),
        sa.Column("status", sa.String(20), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error_code", sa.String(64), nullable=True),
        sa.Column("last_error_metadata", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("processed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("source_type", "source_key", name="uq_finding_generation_jobs_source"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "evaluation_run_id"], ["evaluation_runs.tenant_id", "evaluation_runs.id"],
            name="fk_finding_jobs_evaluation_run", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "replay_id"],
            ["conversation_evaluation_replays.tenant_id", "conversation_evaluation_replays.replay_id"],
            name="fk_finding_jobs_replay", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "(source_type = 'evaluation_run' AND evaluation_run_id IS NOT NULL AND replay_id IS NULL "
            "AND source_key = CAST(evaluation_run_id AS VARCHAR)) OR "
            "(source_type = 'conversation_replay' AND evaluation_run_id IS NULL AND replay_id IS NOT NULL "
            "AND source_key = replay_id)",
            name="ck_finding_generation_jobs_source_identity",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'completed', 'mapping_review', 'failed')",
            name="ck_finding_generation_jobs_status",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="ck_finding_generation_jobs_attempt_count"),
    )
    op.create_index(
        "ix_finding_generation_jobs_pending", "finding_generation_jobs", ["id"],
        postgresql_where=sa.text("status = 'pending'"),
    )

    op.execute(
        "CREATE FUNCTION sentinelx_reject_finding_history_mutation() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN "
        "RAISE EXCEPTION 'finding occurrence and case history are append-only' "
        "USING ERRCODE='check_violation'; END $$"
    )
    op.execute(
        "CREATE TRIGGER trg_finding_occurrences_append_only BEFORE UPDATE OR DELETE "
        "ON finding_occurrences FOR EACH ROW EXECUTE FUNCTION sentinelx_reject_finding_history_mutation()"
    )
    op.execute(
        "CREATE TRIGGER trg_finding_case_events_append_only BEFORE UPDATE OR DELETE "
        "ON finding_case_events FOR EACH ROW EXECUTE FUNCTION sentinelx_reject_finding_history_mutation()"
    )

    # Backfill only durable source references. The projector validates and creates
    # occurrences after upgrade; this keeps migration DDL independent of JSON parsing.
    op.execute(
        "INSERT INTO finding_generation_jobs (source_type, source_key, tenant_id, evaluation_run_id) "
        "SELECT 'evaluation_run', id::text, tenant_id, id FROM evaluation_runs WHERE status <> 'failed' "
        "ON CONFLICT (source_type, source_key) DO NOTHING"
    )
    op.execute(
        "INSERT INTO finding_generation_jobs (source_type, source_key, tenant_id, replay_id) "
        "SELECT 'conversation_replay', replay_id, tenant_id, replay_id "
        "FROM conversation_evaluation_replays ON CONFLICT (source_type, source_key) DO NOTHING"
    )


def downgrade() -> None:
    raise RuntimeError(
        "Finding occurrences and case history are forward-only; restore from backup rather than deleting findings"
    )
