"""Add provider-neutral operator memberships, role grants, service scopes, and RLS.

Revision ID: 0011_operator_identity
Revises: 0010_risk_scoring
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0011_operator_identity"
down_revision = "0010_risk_scoring"
branch_labels = None
depends_on = None


def _create_no_delete_trigger(table: str, function: str) -> None:
    op.execute(
        f"""CREATE FUNCTION {function}() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION '{table} history cannot be deleted';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER trg_{table}_no_delete BEFORE DELETE ON {table} "
        f"FOR EACH ROW EXECUTE FUNCTION {function}()"
    )


def _create_immutable_identity_trigger(table: str, function: str, identity_columns: list[str]) -> None:
    new_columns = ", ".join(f"NEW.{column}" for column in identity_columns)
    old_columns = ", ".join(f"OLD.{column}" for column in identity_columns)
    op.execute(
        f"""CREATE FUNCTION {function}() RETURNS trigger AS $$
        BEGIN
            IF ROW({new_columns}) IS DISTINCT FROM ROW({old_columns}) THEN
                RAISE EXCEPTION '{table} identity is immutable';
            END IF;
            IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                RAISE EXCEPTION '{table} revocation is permanent';
            END IF;
            IF OLD.is_active = FALSE AND NEW.is_active IS DISTINCT FROM FALSE THEN
                RAISE EXCEPTION '{table} revocation is permanent';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        f"CREATE TRIGGER trg_{table}_immutable_identity BEFORE UPDATE ON {table} "
        f"FOR EACH ROW EXECUTE FUNCTION {function}()"
    )
    _create_no_delete_trigger(table, f"{function}_no_delete")


def upgrade() -> None:
    op.create_table(
        "operator_identities",
        sa.Column("operator_id", sa.Uuid(), primary_key=True, nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("subject", sa.String(512), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("issuer", "subject", name="uq_operator_identities_issuer_subject"),
        sa.CheckConstraint("length(btrim(issuer)) > 0", name="ck_operator_identities_issuer_nonblank"),
        sa.CheckConstraint("length(btrim(subject)) > 0", name="ck_operator_identities_subject_nonblank"),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND is_active) OR (revoked_at IS NOT NULL AND NOT is_active)",
            name="ck_operator_identities_revocation_state",
        ),
    )

    op.create_table(
        "tenant_operator_memberships",
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("operator_id", sa.Uuid(), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("tenant_id", "operator_id", name="pk_tenant_operator_memberships"),
        sa.UniqueConstraint("tenant_id", "operator_id", name="uq_tenant_operator_memberships_identity"),
        sa.ForeignKeyConstraint(
            ["operator_id"], ["operator_identities.operator_id"],
            name="fk_tenant_operator_memberships_identity", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("length(btrim(tenant_id)) > 0", name="ck_tenant_operator_memberships_tenant"),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND is_active) OR (revoked_at IS NOT NULL AND NOT is_active)",
            name="ck_tenant_operator_memberships_revocation_state",
        ),
    )
    op.create_index(
        "ix_tenant_operator_memberships_active", "tenant_operator_memberships",
        ["tenant_id", "operator_id", "is_active"],
    )

    op.create_table(
        "tenant_operator_role_grants",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("operator_id", sa.Uuid(), nullable=False),
        sa.Column("role", sa.String(24), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id", "operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_tenant_operator_role_grants_membership", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "role IN ('viewer', 'responder', 'manager', 'tenant_admin')",
            name="ck_tenant_operator_role_grants_role",
        ),
        sa.CheckConstraint("length(btrim(tenant_id)) > 0", name="ck_tenant_operator_role_grants_tenant"),
    )
    op.create_index(
        "uq_tenant_operator_role_grants_active", "tenant_operator_role_grants",
        ["tenant_id", "operator_id", "role"], unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "ix_tenant_operator_role_grants_lookup", "tenant_operator_role_grants",
        ["tenant_id", "operator_id", "revoked_at"],
    )

    op.create_table(
        "operator_access_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("operator_id", sa.Uuid(), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("role", sa.String(24), nullable=True),
        sa.Column("actor_label", sa.String(256), nullable=False),
        sa.Column("change_reference", sa.String(256), nullable=False),
        sa.Column("event_metadata", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "operator_id"],
            ["tenant_operator_memberships.tenant_id", "tenant_operator_memberships.operator_id"],
            name="fk_operator_access_events_membership", ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "event_type IN ('membership_granted', 'membership_revoked', 'role_granted', 'role_revoked')",
            name="ck_operator_access_events_type",
        ),
        sa.CheckConstraint(
            "((event_type IN ('membership_granted', 'membership_revoked') AND role IS NULL) OR "
            "(event_type IN ('role_granted', 'role_revoked') AND role IN "
            "('viewer', 'responder', 'manager', 'tenant_admin'))) ",
            name="ck_operator_access_events_role_shape",
        ),
        sa.CheckConstraint("length(btrim(actor_label)) > 0", name="ck_operator_access_events_actor_nonblank"),
        sa.CheckConstraint(
            "length(btrim(change_reference)) > 0", name="ck_operator_access_events_reference_nonblank"
        ),
    )
    op.create_index(
        "ix_operator_access_events_tenant_operator_created", "operator_access_events",
        ["tenant_id", "operator_id", "created_at"],
    )

    op.create_table(
        "incident_service_identities",
        sa.Column("service_id", sa.String(128), primary_key=True, nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("display_name", sa.String(128), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("service_id", "actor_type", name="uq_incident_service_identity_type"),
        sa.CheckConstraint("actor_type IN ('system', 'worker')", name="ck_incident_service_actor_type"),
        sa.CheckConstraint("length(btrim(service_id)) > 0", name="ck_incident_service_id_nonblank"),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND is_active) OR (revoked_at IS NOT NULL AND NOT is_active)",
            name="ck_incident_service_revocation_state",
        ),
    )

    op.create_table(
        "tenant_incident_service_grants",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("service_id", sa.String(128), nullable=False),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("allowed_actions", postgresql.JSONB(), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("tenant_id", "service_id", "actor_type", name="uq_tenant_incident_service_grants_identity"),
        sa.ForeignKeyConstraint(
            ["service_id", "actor_type"],
            ["incident_service_identities.service_id", "incident_service_identities.actor_type"],
            name="fk_tenant_incident_service_grants_identity", ondelete="RESTRICT",
        ),
        sa.CheckConstraint("actor_type IN ('system', 'worker')", name="ck_tenant_incident_service_actor_type"),
        sa.CheckConstraint(
            "jsonb_typeof(allowed_actions) = 'array'", name="ck_tenant_incident_service_actions_array"
        ),
        sa.CheckConstraint("length(btrim(tenant_id)) > 0", name="ck_tenant_incident_service_tenant"),
    )
    op.create_index(
        "uq_tenant_incident_service_grants_active", "tenant_incident_service_grants",
        ["tenant_id", "service_id", "actor_type"], unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )
    op.create_index(
        "ix_tenant_incident_service_grants_tenant", "tenant_incident_service_grants",
        ["tenant_id", "service_id", "revoked_at"],
    )

    _create_immutable_identity_trigger(
        "operator_identities", "guard_operator_identities",
        ["operator_id", "issuer", "subject", "created_at"],
    )
    _create_immutable_identity_trigger(
        "tenant_operator_memberships", "guard_tenant_operator_memberships",
        ["tenant_id", "operator_id", "created_at"],
    )
    _create_no_delete_trigger("tenant_operator_role_grants", "guard_tenant_operator_role_grants")
    op.execute(
        """CREATE FUNCTION guard_tenant_operator_role_grants_update() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.tenant_id, NEW.operator_id, NEW.role, NEW.granted_at) IS DISTINCT FROM
               ROW(OLD.tenant_id, OLD.operator_id, OLD.role, OLD.granted_at) THEN
                RAISE EXCEPTION 'operator role grant is immutable except for revocation';
            END IF;
            IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                RAISE EXCEPTION 'operator role revocation is permanent';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER trg_tenant_operator_role_grants_immutable "
        "BEFORE UPDATE ON tenant_operator_role_grants "
        "FOR EACH ROW EXECUTE FUNCTION guard_tenant_operator_role_grants_update()"
    )
    _create_no_delete_trigger("operator_access_events", "guard_operator_access_events")
    _create_immutable_identity_trigger(
        "incident_service_identities", "guard_incident_service_identities",
        ["service_id", "actor_type", "display_name", "created_at"],
    )
    _create_no_delete_trigger("tenant_incident_service_grants", "guard_tenant_incident_service_grants")
    op.execute(
        """CREATE FUNCTION guard_tenant_incident_service_grants_update() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.tenant_id, NEW.service_id, NEW.actor_type, NEW.allowed_actions, NEW.granted_at)
               IS DISTINCT FROM ROW(OLD.tenant_id, OLD.service_id, OLD.actor_type, OLD.allowed_actions,
                                    OLD.granted_at) THEN
                RAISE EXCEPTION 'service grant is immutable except for revocation';
            END IF;
            IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
                RAISE EXCEPTION 'service grant revocation is permanent';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql"""
    )
    op.execute(
        "CREATE TRIGGER trg_tenant_incident_service_grants_immutable "
        "BEFORE UPDATE ON tenant_incident_service_grants "
        "FOR EACH ROW EXECUTE FUNCTION guard_tenant_incident_service_grants_update()"
    )

    # RLS on all tenant-scoped membership and service-grant rows. The operator
    # self-read policy is used only to discover a membership after the verified
    # principal has set app.operator_id; writes require app.tenant_id.
    tenant_tables = (
        "tenant_operator_memberships",
        "tenant_operator_role_grants",
        "operator_access_events",
        "tenant_incident_service_grants",
    )
    for table in tenant_tables:
        op.execute(f'ALTER TABLE {table} ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE {table} FORCE ROW LEVEL SECURITY')

    for table in ("tenant_operator_memberships", "tenant_operator_role_grants"):
        op.execute(
            f"""CREATE POLICY {table}_self_or_tenant_read ON {table}
            FOR SELECT USING (
                tenant_id = nullif(current_setting('app.tenant_id', true), '')
                OR (nullif(current_setting('app.tenant_id', true), '') IS NULL
                    AND operator_id::text = nullif(current_setting('app.operator_id', true), ''))
            )"""
        )
        op.execute(
            f"""CREATE POLICY {table}_tenant_insert ON {table}
            FOR INSERT WITH CHECK (
                tenant_id = nullif(current_setting('app.tenant_id', true), '')
            )"""
        )
        op.execute(
            f"""CREATE POLICY {table}_tenant_update ON {table}
            FOR UPDATE USING (
                tenant_id = nullif(current_setting('app.tenant_id', true), '')
            ) WITH CHECK (
                tenant_id = nullif(current_setting('app.tenant_id', true), '')
            )"""
        )
    op.execute(
        """CREATE POLICY operator_access_events_self_or_tenant_read ON operator_access_events
        FOR SELECT USING (
            tenant_id = nullif(current_setting('app.tenant_id', true), '')
            OR (nullif(current_setting('app.tenant_id', true), '') IS NULL
                AND operator_id::text = nullif(current_setting('app.operator_id', true), ''))
        )"""
    )
    op.execute(
        """CREATE POLICY operator_access_events_tenant_insert ON operator_access_events
        FOR INSERT WITH CHECK (
            tenant_id = nullif(current_setting('app.tenant_id', true), '')
        )"""
    )
    for command in ("SELECT", "INSERT", "UPDATE"):
        if command == "SELECT":
            policy = "tenant_incident_service_grants_tenant_read"
            clause = "USING (tenant_id = nullif(current_setting('app.tenant_id', true), ''))"
        elif command == "INSERT":
            policy = "tenant_incident_service_grants_tenant_insert"
            clause = "WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), ''))"
        else:
            policy = "tenant_incident_service_grants_tenant_update"
            clause = (
                "USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')) "
                "WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), ''))"
            )
        op.execute(f"CREATE POLICY {policy} ON tenant_incident_service_grants FOR {command} {clause}")


def downgrade() -> None:
    raise RuntimeError(
        "Operator identity and access history is retained; restore from a reviewed backup instead"
    )
