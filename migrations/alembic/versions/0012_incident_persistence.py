"""Add tenant-scoped incidents and append-only command history.

Revision ID: 0012_incident_persistence
Revises: 0011_operator_identity
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0012_incident_persistence"
down_revision = "0011_operator_identity"
branch_labels = None
depends_on = None


def _tenant_rls(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY {table}_tenant_scope ON {table} "
        "USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')) "
        "WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), ''))"
    )


def _append_only(table: str) -> None:
    function = f"guard_{table}_append_only"
    op.execute(
        f"""CREATE FUNCTION {function}() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION '{table} is append-only';
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER trg_{table}_append_only BEFORE UPDATE OR DELETE ON {table} "
        f"FOR EACH ROW EXECUTE FUNCTION {function}()"
    )


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("status", sa.String(16), server_default="open", nullable=False),
        sa.Column("priority", sa.String(32), nullable=True),
        sa.Column("assignee_operator_id", sa.Uuid(), nullable=True),
        sa.Column("created_by_operator_id", sa.Uuid(), nullable=False),
        sa.Column("create_idempotency_key", sa.String(128), nullable=False),
        sa.Column("create_fingerprint", sa.String(64), nullable=False),
        sa.Column("version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("first_acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_investigated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("current_resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.UniqueConstraint("tenant_id", "id", name="uq_incidents_tenant_id"),
        sa.UniqueConstraint("tenant_id", "create_idempotency_key", name="uq_incidents_create_idempotency"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "created_by_operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_incidents_creator_membership", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "assignee_operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_incidents_assignee_membership", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'investigating', 'resolved', 'closed')",
            name="ck_incidents_status",
        ),
        sa.CheckConstraint("status NOT IN ('resolved', 'closed')", name="ck_incidents_policy_gated_status"),
        sa.CheckConstraint(
            "current_resolved_at IS NULL AND closed_at IS NULL",
            name="ck_incidents_policy_gated_timestamps",
        ),
        sa.CheckConstraint("version >= 1", name="ck_incidents_version"),
        sa.CheckConstraint("length(btrim(tenant_id)) > 0", name="ck_incidents_tenant_nonblank"),
        sa.CheckConstraint("priority IS NULL", name="ck_incidents_priority_gated"),
    )
    op.create_index("ix_incidents_tenant_status_updated", "incidents", ["tenant_id", "status", "updated_at"])
    op.create_index(
        "ix_incidents_tenant_assignee_status", "incidents",
        ["tenant_id", "assignee_operator_id", "status", "updated_at"],
    )
    op.create_table(
        "incident_case_links",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Integer(), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("unlinked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"], ["incidents.tenant_id", "incidents.id"],
            name="fk_incident_case_links_incident", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "case_id"], ["finding_cases.tenant_id", "finding_cases.id"],
            name="fk_incident_case_links_finding_case", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("unlinked_at IS NULL OR unlinked_at >= linked_at", name="ck_incident_case_links_time_order"),
    )
    op.create_index(
        "uq_incident_case_links_active_case", "incident_case_links", ["tenant_id", "case_id"],
        unique=True, postgresql_where=sa.text("unlinked_at IS NULL"),
    )
    op.create_index(
        "ix_incident_case_links_tenant_incident", "incident_case_links", ["tenant_id", "incident_id", "linked_at"]
    )
    op.create_table(
        "incident_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_operator_id", sa.Uuid(), nullable=True),
        sa.Column("actor_service_id", sa.String(128), nullable=True),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("command_key", sa.String(128), nullable=False),
        sa.Column("request_fingerprint", sa.String(64), nullable=False),
        sa.Column("version_before", sa.Integer(), nullable=False),
        sa.Column("version_after", sa.Integer(), nullable=False),
        sa.Column("prior_status", sa.String(16), nullable=True),
        sa.Column("new_status", sa.String(16), nullable=True),
        sa.Column("reason_code", sa.String(64), nullable=True),
        sa.Column("event_metadata", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "incident_id"], ["incidents.tenant_id", "incidents.id"],
            name="fk_incident_events_incident", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "actor_operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_incident_events_operator", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "actor_service_id", "actor_type"],
            ["tenant_incident_service_grants.tenant_id", "tenant_incident_service_grants.service_id",
             "tenant_incident_service_grants.actor_type"],
            name="fk_incident_events_service_grant", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("actor_type IN ('human', 'system', 'worker')", name="ck_incident_events_actor_type"),
        sa.CheckConstraint(
            "(actor_type = 'human' AND actor_operator_id IS NOT NULL AND actor_service_id IS NULL) OR "
            "(actor_type IN ('system', 'worker') AND actor_operator_id IS NULL AND actor_service_id IS NOT NULL)",
            name="ck_incident_events_actor_shape",
        ),
        sa.CheckConstraint("version_after = version_before + 1", name="ck_incident_events_version_step"),
        sa.CheckConstraint(
            "event_type IN ('created', 'case_linked', 'case_unlinked', 'assigned', 'unassigned', "
            "'acknowledged', 'investigating', 'resolved', 'closed', 'reopened', 'priority_changed', 'note_added')",
            name="ck_incident_events_type",
        ),
        sa.CheckConstraint(
            "event_type NOT IN ('unassigned', 'resolved', 'closed', 'reopened', 'priority_changed', 'note_added')",
            name="ck_incident_events_policy_gated_types",
        ),
        sa.UniqueConstraint("tenant_id", "incident_id", "version_after", name="uq_incident_events_version"),
        sa.UniqueConstraint("tenant_id", "incident_id", "command_key", name="uq_incident_events_command"),
    )
    op.create_index(
        "ix_incident_events_tenant_incident_created", "incident_events",
        ["tenant_id", "incident_id", "created_at", "id"],
    )

    op.execute(
        """CREATE FUNCTION guard_incidents_update() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.tenant_id, NEW.id, NEW.created_by_operator_id, NEW.create_idempotency_key,
                   NEW.create_fingerprint, NEW.created_at) IS DISTINCT FROM
               ROW(OLD.tenant_id, OLD.id, OLD.created_by_operator_id, OLD.create_idempotency_key,
                   OLD.create_fingerprint, OLD.created_at) THEN
                RAISE EXCEPTION 'incident identity is immutable';
            END IF;
            IF NEW.version <> OLD.version + 1 THEN
                RAISE EXCEPTION 'incident update must increment version exactly once';
            END IF;
            IF OLD.first_acknowledged_at IS NOT NULL AND NEW.first_acknowledged_at IS DISTINCT FROM OLD.first_acknowledged_at THEN
                RAISE EXCEPTION 'first acknowledgement timestamp is write-once';
            END IF;
            IF OLD.first_investigated_at IS NOT NULL AND NEW.first_investigated_at IS DISTINCT FROM OLD.first_investigated_at THEN
                RAISE EXCEPTION 'first investigation timestamp is write-once';
            END IF;
            IF OLD.status <> NEW.status AND NOT (
                (OLD.status = 'open' AND NEW.status IN ('acknowledged', 'investigating')) OR
                (OLD.status = 'acknowledged' AND NEW.status = 'investigating') OR
                (OLD.status = 'investigating' AND NEW.status = 'resolved') OR
                (OLD.status = 'resolved' AND NEW.status IN ('investigating', 'closed'))
            ) THEN
                RAISE EXCEPTION 'invalid incident status transition';
            END IF;
            IF OLD.status = 'closed' AND NEW.status <> 'closed' THEN
                RAISE EXCEPTION 'closed incidents cannot be reopened';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute("CREATE TRIGGER trg_incidents_update BEFORE UPDATE ON incidents FOR EACH ROW EXECUTE FUNCTION guard_incidents_update()")
    op.execute(
        """CREATE FUNCTION guard_incident_case_links_update() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.id, NEW.tenant_id, NEW.incident_id, NEW.case_id, NEW.linked_at) IS DISTINCT FROM
               ROW(OLD.id, OLD.tenant_id, OLD.incident_id, OLD.case_id, OLD.linked_at) THEN
                RAISE EXCEPTION 'incident case link identity is immutable';
            END IF;
            IF OLD.unlinked_at IS NOT NULL OR NEW.unlinked_at IS NULL THEN
                RAISE EXCEPTION 'incident case link can only be deactivated once';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER trg_incident_case_links_update BEFORE UPDATE ON incident_case_links "
        "FOR EACH ROW EXECUTE FUNCTION guard_incident_case_links_update()"
    )
    for table in ("incidents", "incident_case_links"):
        function = f"guard_{table}_no_delete"
        op.execute(
            f"""CREATE FUNCTION {function}() RETURNS trigger AS $$
            BEGIN RAISE EXCEPTION '{table} rows cannot be deleted'; END;
            $$ LANGUAGE plpgsql"""
        )
        op.execute(f"CREATE TRIGGER trg_{table}_no_delete BEFORE DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION {function}()")
    _append_only("incident_events")

    op.execute(
        """CREATE FUNCTION check_incident_active_case_link() RETURNS trigger AS $$
        DECLARE current_tenant text; current_incident integer; current_status text; active_count integer;
        BEGIN
            current_tenant := COALESCE(NEW.tenant_id, OLD.tenant_id);
            IF TG_TABLE_NAME = 'incidents' THEN
                current_incident := COALESCE(NEW.id, OLD.id);
            ELSE
                current_incident := COALESCE(NEW.incident_id, OLD.incident_id);
            END IF;
            SELECT status INTO current_status FROM incidents WHERE tenant_id=current_tenant AND id=current_incident;
            IF current_status IS NULL THEN RETURN NULL; END IF;
            SELECT count(*) INTO active_count FROM incident_case_links
             WHERE tenant_id=current_tenant AND incident_id=current_incident AND unlinked_at IS NULL;
            IF (current_status = 'closed' AND active_count <> 0)
               OR (current_status <> 'closed' AND active_count = 0) THEN
                RAISE EXCEPTION 'incident active case link invariant violated';
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql"""
    )
    for table in ("incidents", "incident_case_links"):
        op.execute(
            f"CREATE CONSTRAINT TRIGGER trg_{table}_active_case_link AFTER INSERT OR UPDATE ON {table} "
            "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_incident_active_case_link()"
        )
    op.execute(
        """CREATE FUNCTION check_incident_audit_event() RETURNS trigger AS $$
        DECLARE current_id integer; current_tenant text; current_version integer;
        BEGIN
            current_id := NEW.id;
            current_tenant := NEW.tenant_id;
            current_version := NEW.version;
            IF NOT EXISTS (
                SELECT 1 FROM incident_events
                 WHERE tenant_id = current_tenant AND incident_id = current_id
                   AND version_after = current_version
            ) THEN
                RAISE EXCEPTION 'incident mutation requires a matching audit event';
            END IF;
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE CONSTRAINT TRIGGER trg_incidents_audit_event AFTER INSERT OR UPDATE ON incidents "
        "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_incident_audit_event()"
    )

    for table in ("incidents", "incident_case_links", "incident_events"):
        _tenant_rls(table)


def downgrade() -> None:
    raise RuntimeError(
        "Incident audit records are retained and this revision is forward-only; "
        "restore from a reviewed backup instead"
    )
