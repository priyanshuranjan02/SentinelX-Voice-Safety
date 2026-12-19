"""Live RLS and tenant-role checks against Alembic-created tables."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import create_engine, event, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from postgres_test_support import install_test_search_path, validate_test_database_url
from test_finding_persistence_postgres import isolated_database
from src.core.config import settings
from src.db.models import (
    OperatorAccessEvent,
    OperatorIdentity,
    TenantOperatorMembership,
    TenantOperatorRoleGrant,
)
from src.operators.access import (
    OperatorAccessDenied,
    RUNTIME_PROTECTED_TABLES,
    UnsafeRuntimeDatabaseRole,
    require_safe_runtime_role,
    resolve_operator_context,
)
from src.operators.identity import OperatorPrincipal
from src.operators.provisioning import provision_operator_membership, revoke_operator_membership

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL"),
    reason=(
        "requires TEST_DATABASE_URL targeting disposable sentinelx_test; "
        "actual provisioner coverage also requires TEST_PROVISIONER_DATABASE_URL"
    ),
)
TEST_RUNTIME_DATABASE_URL = os.getenv("TEST_RUNTIME_DATABASE_URL")


def _runtime_sessions_for_schema(schema):
    if not TEST_RUNTIME_DATABASE_URL:
        pytest.skip("requires TEST_RUNTIME_DATABASE_URL using standalone sentinelx_runtime on sentinelx_test")
    safe_url = validate_test_database_url(
        TEST_RUNTIME_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
    )
    if make_url(safe_url).username != "sentinelx_runtime":
        pytest.fail("TEST_RUNTIME_DATABASE_URL must use standalone sentinelx_runtime")
    engine = create_engine(
        safe_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
    )
    install_test_search_path(engine, schema)
    return engine, sessionmaker(bind=engine, expire_on_commit=False)


def test_runtime_rls_and_explicit_role_grants_are_tenant_scoped():
    if not TEST_RUNTIME_DATABASE_URL:
        pytest.skip("requires TEST_RUNTIME_DATABASE_URL using standalone sentinelx_runtime on sentinelx_test")
    with isolated_database() as (sessions, engine, schema, _admin_engine):
        runtime_engine, runtime_sessions = _runtime_sessions_for_schema(schema)
        principal = OperatorPrincipal(issuer="https://identity.example", subject="operator-1")
        other_principal = OperatorPrincipal(issuer="https://identity.example", subject="operator-2")

        with sessions.begin() as db:
            operator_id, created, roles = provision_operator_membership(
                db, tenant_id="tenant-a", issuer=principal.issuer, subject=principal.subject,
                roles={"viewer"}, actor_label="test-ops", change_reference="test-grant-1",
            )
            assert created is True and roles == ("viewer",)
            same_operator_id, created, _roles = provision_operator_membership(
                db, tenant_id="tenant-b", issuer=principal.issuer, subject=principal.subject,
                roles={"tenant_admin"}, actor_label="test-ops", change_reference="test-grant-2",
            )
            assert same_operator_id == operator_id and created is True
            other_operator_id, created, _roles = provision_operator_membership(
                db, tenant_id="tenant-a", issuer=other_principal.issuer, subject=other_principal.subject,
                roles={"responder"}, actor_label="test-ops", change_reference="test-grant-3",
            )
            assert created is True
            repeated_id, created, _roles = provision_operator_membership(
                db, tenant_id="tenant-a", issuer=principal.issuer, subject=principal.subject,
                roles={"viewer"}, actor_label="test-ops", change_reference="test-grant-4",
            )
            assert repeated_id == operator_id and created is False
            assert db.scalar(select(func.count()).select_from(OperatorAccessEvent)) == 6

        with engine.begin() as connection:
            connection.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO sentinelx_runtime'))
            connection.execute(text(
                'GRANT SELECT ON operator_identities, tenant_operator_memberships, '
                'tenant_operator_role_grants TO sentinelx_runtime'
            ))

        try:
            with runtime_sessions.begin() as db:
                context = resolve_operator_context(
                    db,
                    principal=principal,
                    tenant_id="tenant-a",
                    required_roles=frozenset({"viewer", "responder", "manager"}),
                    protected_schema=schema,
                )
                assert context.operator_id == operator_id
                assert context.tenant_id == "tenant-a"
                assert context.roles == frozenset({"viewer"})
                assert db.scalar(text("SELECT current_user")) == "sentinelx_runtime"

                # Once a tenant context is established, even this multi-tenant
                # operator sees rows only for the selected tenant.
                memberships = db.scalars(select(TenantOperatorMembership)).all()
                assert {row.tenant_id for row in memberships} == {"tenant-a"}
                grants = db.scalars(select(TenantOperatorRoleGrant)).all()
                assert {(row.tenant_id, row.role) for row in grants} == {
                    ("tenant-a", "viewer"), ("tenant-a", "responder")
                }
                with pytest.raises(DBAPIError):
                    with db.begin_nested():
                        db.execute(text("CREATE TABLE runtime_role_must_not_ddl (id integer)"))

            # tenant_admin by itself is intentionally not an incident role.
            with runtime_sessions.begin() as db:
                with pytest.raises(OperatorAccessDenied, match="lacks an explicit role"):
                    resolve_operator_context(
                        db,
                        principal=principal,
                        tenant_id="tenant-b",
                        required_roles=frozenset({"viewer", "responder", "manager"}),
                        protected_schema=schema,
                    )

            # No operator or tenant GUC means FORCE RLS returns no membership data.
            with runtime_sessions.begin() as db:
                assert db.scalar(select(func.count()).select_from(TenantOperatorMembership)) == 0
                assert db.scalar(select(func.count()).select_from(TenantOperatorRoleGrant)) == 0
                assert db.scalar(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user")) is False

            with sessions.begin() as db:
                revoked = revoke_operator_membership(
                    db, tenant_id="tenant-a", issuer=other_principal.issuer,
                    subject=other_principal.subject, actor_label="test-ops",
                    change_reference="test-revoke-1",
                )
                assert revoked is True
                membership = db.get(TenantOperatorMembership, ("tenant-a", other_operator_id))
                assert membership is not None and membership.is_active is False
                assert membership.revoked_at is not None
                grant = db.scalar(select(TenantOperatorRoleGrant).where(
                    TenantOperatorRoleGrant.tenant_id == "tenant-a",
                    TenantOperatorRoleGrant.operator_id == other_operator_id,
                ))
                assert grant is not None and grant.revoked_at is not None
                assert db.scalar(select(func.count()).select_from(OperatorAccessEvent).where(
                    OperatorAccessEvent.operator_id == other_operator_id,
                    OperatorAccessEvent.event_type == "membership_revoked",
                )) == 1

            with sessions.begin() as db:
                with pytest.raises(ValueError, match="membership is revoked"):
                    with db.begin_nested():
                        provision_operator_membership(
                            db, tenant_id="tenant-a", issuer=other_principal.issuer,
                            subject=other_principal.subject, roles={"responder"},
                            actor_label="test-ops", change_reference="test-regrant-denied",
                        )
        finally:
            runtime_engine.dispose()


def test_transaction_local_tenant_context_does_not_leak_through_pool():
    with isolated_database() as (_sessions, engine, _schema, _admin_engine):
        with engine.connect() as connection:
            with connection.begin():
                connection.execute(text("SELECT set_config('app.tenant_id', 'tenant-transient', true)"))
                assert connection.scalar(text("SELECT current_setting('app.tenant_id', true)")) == "tenant-transient"
            with connection.begin():
                value = connection.scalar(text("SELECT current_setting('app.tenant_id', true)"))
                assert value != "tenant-transient"


def test_live_preflight_checks_shared_inventory_in_isolated_schema():
    if not TEST_RUNTIME_DATABASE_URL:
        pytest.skip("requires TEST_RUNTIME_DATABASE_URL using standalone sentinelx_runtime on sentinelx_test")
    with isolated_database() as (_sessions, engine, schema, _admin_engine):
        runtime_engine, _runtime_sessions = _runtime_sessions_for_schema(schema)
        original_table_owner = None
        original_owner_create_granted = False
        owner_changed = False
        try:
            with engine.begin() as connection:
                connection.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO sentinelx_runtime'))
                original_table_owner = connection.scalar(text(
                    "SELECT pg_get_userbyid(relowner) FROM pg_class "
                    "WHERE oid=to_regclass(:table_name)"
                ), {"table_name": f'"{schema}".operator_access_events'})
                assert original_table_owner is not None
            with runtime_engine.connect() as connection:
                require_safe_runtime_role(
                    connection, protected_tables=RUNTIME_PROTECTED_TABLES,
                    protected_schema=schema,
                    expected_role="sentinelx_runtime",
                )

            # Check actual catalog edges in both directions. pg_has_role(...,
            # 'MEMBER') also reports true for superusers, even without a grant.
            with engine.begin() as connection:
                assert connection.scalar(text(
                    "SELECT EXISTS ("
                    "SELECT 1 FROM pg_auth_members m "
                    "WHERE (m.roleid = (SELECT oid FROM pg_roles WHERE rolname='sentinelx_runtime') "
                    "AND m.member = (SELECT oid FROM pg_roles WHERE rolname=current_user)) "
                    "OR (m.roleid = (SELECT oid FROM pg_roles WHERE rolname=current_user) "
                    "AND m.member = (SELECT oid FROM pg_roles WHERE rolname='sentinelx_runtime'))"
                    ")"
                )) is False, "test administrator must have no direct runtime membership edge"
                connection.execute(text(f'GRANT CREATE ON SCHEMA "{schema}" TO sentinelx_runtime'))
                connection.execute(text(
                    f'ALTER TABLE "{schema}".operator_access_events OWNER TO sentinelx_runtime'
                ))
                owner_changed = True
                connection.execute(text(f'REVOKE CREATE ON SCHEMA "{schema}" FROM sentinelx_runtime'))
            with runtime_engine.connect() as connection:
                with pytest.raises(UnsafeRuntimeDatabaseRole, match="protected table operator_access_events"):
                    require_safe_runtime_role(
                        connection, protected_tables=RUNTIME_PROTECTED_TABLES,
                        protected_schema=schema,
                        expected_role="sentinelx_runtime",
                    )
        finally:
            runtime_engine.dispose()
            if owner_changed:
                with engine.begin() as connection:
                    connection.execute(text(f'REVOKE CREATE ON SCHEMA "{schema}" FROM sentinelx_runtime'))
                    current_owner = connection.scalar(text(
                        "SELECT pg_get_userbyid(relowner) FROM pg_class "
                        "WHERE oid=to_regclass(:table_name)"
                    ), {"table_name": f'"{schema}".operator_access_events'})
                    if owner_changed and current_owner == "sentinelx_runtime":
                        quoted_owner = connection.dialect.identifier_preparer.quote(original_table_owner)
                        original_owner_can_create = connection.scalar(text(
                            "SELECT has_schema_privilege(:owner, :schema, 'CREATE')"
                        ), {"owner": original_table_owner, "schema": schema})
                        if not original_owner_can_create:
                            connection.execute(text(
                                f'GRANT CREATE ON SCHEMA "{schema}" TO {quoted_owner}'
                            ))
                            original_owner_create_granted = True
                        connection.execute(text(
                            f'ALTER TABLE "{schema}".operator_access_events OWNER TO {quoted_owner}'
                        ))
                        if original_owner_create_granted:
                            connection.execute(text(
                                f'REVOKE CREATE ON SCHEMA "{schema}" FROM {quoted_owner}'
                            ))


def test_provisioning_works_with_only_documented_provisioner_grants():
    """Exercise provisioning with SELECT/INSERT identities and INSERT-only audit access."""
    with isolated_database() as (sessions, engine, schema, _admin_engine):
        role_name = f"sx_provisioner_{uuid.uuid4().hex[:12]}"
        statements = []

        def capture_sql(_connection, _cursor, statement, _parameters, _context, _executemany):
            statements.append(statement)

        try:
            with engine.begin() as connection:
                connection.execute(text(f'CREATE ROLE "{role_name}" NOLOGIN'))
                connection.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{role_name}"'))
                for table, privileges in (
                    ("operator_identities", "SELECT, INSERT"),
                    ("tenant_operator_memberships", "SELECT, INSERT, UPDATE"),
                    ("tenant_operator_role_grants", "SELECT, INSERT, UPDATE"),
                    ("operator_access_events", "INSERT"),
                ):
                    connection.execute(text(
                        f'GRANT {privileges} ON TABLE "{schema}".{table} TO "{role_name}"'
                    ))
                connection.execute(text(
                    f'GRANT USAGE ON SEQUENCE "{schema}".tenant_operator_role_grants_id_seq, '
                    f'"{schema}".operator_access_events_id_seq TO "{role_name}"'
                ))
                assert connection.scalar(text(
                    "SELECT has_table_privilege(:role, :table, 'UPDATE')"
                ), {"role": role_name, "table": f'"{schema}".operator_identities'}) is False
                assert connection.scalar(text(
                    "SELECT has_table_privilege(:role, :table, 'SELECT')"
                ), {"role": role_name, "table": f'"{schema}".operator_access_events'}) is False
                assert connection.scalar(text(
                    "SELECT has_sequence_privilege(:role, :sequence, 'USAGE')"
                ), {"role": role_name, "sequence": f'"{schema}".operator_access_events_id_seq'}) is True
        except BaseException:
            with engine.begin() as connection:
                connection.execute(text(f'DROP OWNED BY "{role_name}"'))
                connection.execute(text(f'DROP ROLE "{role_name}"'))
            raise

        principal = OperatorPrincipal(issuer="https://identity.example", subject="provisioned-operator")

        def provision(tenant_id, reference, barrier=None):
            with sessions.begin() as db:
                db.execute(text(f'SET LOCAL ROLE "{role_name}"'))
                if barrier is not None:
                    barrier.wait(timeout=10)
                return provision_operator_membership(
                    db,
                    tenant_id=tenant_id,
                    issuer=principal.issuer,
                    subject=principal.subject,
                    roles={"viewer"},
                    actor_label="test-operator",
                    change_reference=reference,
                )

        from sqlalchemy import event

        event.listen(engine, "before_cursor_execute", capture_sql)
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                barrier = Barrier(2)
                futures = [
                    pool.submit(provision, "tenant-a", f"concurrent-{index}", barrier)
                    for index in range(2)
                ]
                results = [future.result(timeout=15) for future in futures]
            operator_ids = {result[0] for result in results}
            assert len(operator_ids) == 1
            assert sorted(result[1] for result in results) == [False, True]
            assert all(result[2] == ("viewer",) for result in results)

            tenant_a_first = provision("tenant-a", "tenant-a-repeat")
            tenant_b_first = provision("tenant-b", "tenant-b-grant")
            tenant_b_repeat = provision("tenant-b", "tenant-b-repeat")
            assert tenant_a_first[0] == tenant_b_first[0] == tenant_b_repeat[0]
            assert tenant_a_first[1] is False
            assert tenant_b_first[1] is True
            assert tenant_b_repeat[1] is False
            assert tenant_b_first[2] == ("viewer",)
            assert tenant_b_repeat[2] == ("viewer",)
        finally:
            event.remove(engine, "before_cursor_execute", capture_sql)
            with engine.begin() as connection:
                connection.execute(text(f'DROP OWNED BY "{role_name}"'))
                connection.execute(text(f'DROP ROLE "{role_name}"'))

        audit_inserts = [
            statement for statement in statements
            if "INSERT INTO" in statement.upper() and "operator_access_events" in statement
        ]
        assert len(audit_inserts) == 4
        assert all("RETURNING" not in statement.upper() for statement in audit_inserts)
        assert any("nextval" in statement.lower() and "operator_access_events_id_seq" in statement
                   for statement in statements)

        with sessions.begin() as db:
            db.execute(text("SELECT set_config('app.tenant_id', 'tenant-a', true)"))
            operator_id = db.scalar(select(TenantOperatorMembership.operator_id).where(
                TenantOperatorMembership.tenant_id == "tenant-a"
            ))
            assert db.scalar(select(func.count()).select_from(TenantOperatorMembership).where(
                TenantOperatorMembership.tenant_id == "tenant-a",
                TenantOperatorMembership.operator_id == operator_id,
            )) == 1
            assert db.scalar(select(func.count()).select_from(TenantOperatorRoleGrant).where(
                TenantOperatorRoleGrant.tenant_id == "tenant-a",
                TenantOperatorRoleGrant.operator_id == operator_id,
            )) == 1
            assert db.scalar(select(func.count()).select_from(OperatorAccessEvent).where(
                OperatorAccessEvent.tenant_id == "tenant-a",
                OperatorAccessEvent.operator_id == operator_id,
            )) == 2
        with sessions.begin() as db:
            db.execute(text("SELECT set_config('app.tenant_id', 'tenant-b', true)"))
            assert db.scalar(select(func.count()).select_from(TenantOperatorMembership).where(
                TenantOperatorMembership.tenant_id == "tenant-b"
            )) == 1
            assert db.scalar(select(func.count()).select_from(OperatorAccessEvent).where(
                OperatorAccessEvent.tenant_id == "tenant-b"
            )) == 2

        with engine.connect() as connection:
            assert connection.scalar(text(
                "SELECT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = "
                "'trg_operator_access_events_no_update' AND NOT tgisinternal)"
            )) is True
            event_id = connection.scalar(text(
                "SELECT id FROM operator_access_events ORDER BY id LIMIT 1"
            ))
            assert event_id is not None  # legitimate INSERT-only provisioning succeeded
            for statement in (
                "UPDATE operator_access_events SET actor_label='tampered' WHERE id=:id",
                "DELETE FROM operator_access_events WHERE id=:id",
            ):
                with pytest.raises(DBAPIError, match="operator_access_events history cannot be"):
                    with connection.begin_nested():
                        connection.execute(text(statement), {"id": event_id})
                connection.commit()
            assert connection.scalar(text(
                "SELECT count(*) FROM operator_access_events WHERE id=:id"
            ), {"id": event_id}) == 1


def test_actual_provisioner_login_provisions_in_public_with_least_privilege():
    """Exercise the installed public-schema grants through the real login role."""
    admin_database_url = os.getenv("TEST_DATABASE_URL")
    provisioner_database_url = os.getenv("TEST_PROVISIONER_DATABASE_URL")
    if not admin_database_url:
        pytest.skip("requires TEST_DATABASE_URL for disposable sentinelx_test")
    if not provisioner_database_url:
        pytest.skip("requires TEST_PROVISIONER_DATABASE_URL for sentinelx_provisioner on sentinelx_test")

    # Validate both targets before opening any connection. The admin URL is a
    # safety anchor; all application-table operations below use the real
    # provisioner login and the already-provisioned public schema grants.
    validate_test_database_url(
        admin_database_url, settings.database_url, required_database="sentinelx_test"
    )
    safe_provisioner_url = validate_test_database_url(
        provisioner_database_url, settings.database_url, required_database="sentinelx_test"
    )
    if make_url(safe_provisioner_url).username != "sentinelx_provisioner":
        pytest.fail("TEST_PROVISIONER_DATABASE_URL must use sentinelx_provisioner")

    engine = create_engine(
        safe_provisioner_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
    )
    connection = None
    outer_transaction = None
    db = None
    provisioner_session_class = type("ProvisionerIntegrationSession", (Session,), {})
    audit_events_seen = []

    def record_audit_inserts(session, _flush_context, _instances):
        audit_events_seen.extend(
            row for row in session.new if isinstance(row, OperatorAccessEvent)
        )

    event.listen(provisioner_session_class, "before_flush", record_audit_inserts)
    try:
        connection = engine.connect()
        outer_transaction = connection.begin()
        connection.execute(text("SET LOCAL search_path TO public"))
        assert connection.scalar(text("SELECT current_user")) == "sentinelx_provisioner"
        assert connection.scalar(text("SELECT current_schema()")) == "public"

        # Session operations use a savepoint within this externally owned
        # transaction, allowing the test to roll back every inserted row.
        db = sessionmaker(
            bind=connection,
            class_=provisioner_session_class,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )()
        suffix = uuid.uuid4().hex
        tenant_id = f"tenant-provisioner-{suffix}"
        issuer = f"https://identity.example/provisioner/{suffix}"
        subject = f"operator-{suffix}"
        actor_label = f"integration-provisioner-{suffix}"
        change_reference = f"integration-change-{suffix}"
        role = "viewer"

        def effective_table_privilege(table, privilege):
            return db.scalar(
                text("SELECT has_table_privilege(current_user, :table_name, :privilege)"),
                {"table_name": f"public.{table}", "privilege": privilege},
            )

        expected_privileges = {
            "operator_identities": {"SELECT": True, "INSERT": True, "UPDATE": False, "DELETE": False},
            "tenant_operator_memberships": {
                "SELECT": True, "INSERT": True, "UPDATE": True, "DELETE": False,
            },
            "tenant_operator_role_grants": {
                "SELECT": True, "INSERT": True, "UPDATE": True, "DELETE": False,
            },
            "operator_access_events": {"SELECT": False, "INSERT": True, "UPDATE": False, "DELETE": False},
        }
        for table, privileges in expected_privileges.items():
            for privilege, expected in privileges.items():
                assert effective_table_privilege(table, privilege) is expected, (
                    f"unexpected effective {privilege} privilege on public.{table}"
                )
                if privilege in {"SELECT", "INSERT", "UPDATE"}:
                    assert db.scalar(text(
                        "SELECT has_any_column_privilege(current_user, :table_name, :privilege)"
                    ), {"table_name": f"public.{table}", "privilege": privilege}) is expected, (
                        f"unexpected effective column {privilege} privilege on public.{table}"
                    )
            for privilege in ("TRUNCATE", "REFERENCES", "TRIGGER"):
                assert effective_table_privilege(table, privilege) is False, (
                    f"unexpected effective {privilege} privilege on public.{table}"
                )
            assert db.scalar(text(
                "SELECT has_any_column_privilege(current_user, :table_name, 'REFERENCES')"
            ), {"table_name": f"public.{table}"}) is False

        assert db.scalar(text(
            "SELECT has_schema_privilege(current_user, 'public', 'USAGE')"
        )) is True
        assert db.scalar(text(
            "SELECT has_schema_privilege(current_user, 'public', 'CREATE')"
        )) is False
        for sequence in (
            "tenant_operator_role_grants_id_seq",
            "operator_access_events_id_seq",
        ):
            assert db.scalar(text(
                "SELECT has_sequence_privilege(current_user, :sequence_name, 'USAGE')"
            ), {"sequence_name": f"public.{sequence}"}) is True
            for privilege in ("SELECT", "UPDATE"):
                assert db.scalar(text(
                    "SELECT has_sequence_privilege(current_user, :sequence_name, :privilege)"
                ), {"sequence_name": f"public.{sequence}", "privilege": privilege}) is False

        operator_id, created, granted_roles = provision_operator_membership(
            db,
            tenant_id=tenant_id,
            issuer=issuer,
            subject=subject,
            roles={role},
            actor_label=actor_label,
            change_reference=change_reference,
        )
        assert created is True
        assert granted_roles == (role,)
        assert db.scalar(select(OperatorIdentity.operator_id).where(
            OperatorIdentity.issuer == issuer,
            OperatorIdentity.subject == subject,
        )) == operator_id
        membership = db.get(TenantOperatorMembership, (tenant_id, operator_id))
        assert membership is not None and membership.is_active is True
        role_grant = db.scalar(select(TenantOperatorRoleGrant).where(
            TenantOperatorRoleGrant.tenant_id == tenant_id,
            TenantOperatorRoleGrant.operator_id == operator_id,
            TenantOperatorRoleGrant.role == role,
            TenantOperatorRoleGrant.revoked_at.is_(None),
        ))
        assert role_grant is not None

        # The provisioner cannot read audit rows, so confirm the actual flushed
        # INSERTs through the session's pending ORM records. The successful
        # service flush proves INSERT privilege; the second call must add none.
        assert [(row.event_type, row.role) for row in audit_events_seen] == [
            ("membership_granted", None),
            ("role_granted", role),
        ]
        assert all(
            row.tenant_id == tenant_id
            and row.operator_id == operator_id
            and row.actor_label == actor_label
            and row.change_reference == change_reference
            for row in audit_events_seen
        )
        assert provision_operator_membership(
            db,
            tenant_id=tenant_id,
            issuer=issuer,
            subject=subject,
            roles={role},
            actor_label=actor_label,
            change_reference=change_reference,
        ) == (operator_id, False, (role,))
        assert len(audit_events_seen) == 2
        assert db.scalar(select(func.count()).select_from(TenantOperatorMembership).where(
            TenantOperatorMembership.tenant_id == tenant_id,
            TenantOperatorMembership.operator_id == operator_id,
        )) == 1
        assert db.scalar(select(func.count()).select_from(TenantOperatorRoleGrant).where(
            TenantOperatorRoleGrant.tenant_id == tenant_id,
            TenantOperatorRoleGrant.operator_id == operator_id,
            TenantOperatorRoleGrant.revoked_at.is_(None),
        )) == 1

        # Each expected authorization error is isolated in a savepoint so the
        # surrounding provisioner transaction remains usable.
        with pytest.raises(DBAPIError):
            with db.begin_nested():
                db.execute(text("SELECT id FROM public.operator_access_events"))
        with pytest.raises(DBAPIError):
            with db.begin_nested():
                db.execute(text("UPDATE public.operator_access_events SET actor_label = :label"),
                           {"label": actor_label})
        with pytest.raises(DBAPIError):
            with db.begin_nested():
                db.execute(text("UPDATE public.operator_identities SET is_active = true"))

        assert db.scalar(text("SELECT current_user")) == "sentinelx_provisioner"
    finally:
        if db is not None:
            db.close()
        if outer_transaction is not None and outer_transaction.is_active:
            outer_transaction.rollback()
        if connection is not None:
            connection.close()
        event.remove(provisioner_session_class, "before_flush", record_audit_inserts)
        engine.dispose()
