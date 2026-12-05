"""Live RLS and tenant-role checks against Alembic-created tables."""

import os
import uuid

import pytest
from sqlalchemy import func, select, text

from test_finding_persistence_postgres import isolated_database
from src.db.models import (
    OperatorAccessEvent,
    TenantOperatorMembership,
    TenantOperatorRoleGrant,
)
from src.operators.access import (
    OperatorAccessDenied,
    resolve_operator_context,
)
from src.operators.identity import OperatorPrincipal
from src.operators.provisioning import provision_operator_membership, revoke_operator_membership

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_DATABASE_URL"),
    reason="requires TEST_DATABASE_URL targeting disposable sentinelx_test",
)


def test_runtime_rls_and_explicit_role_grants_are_tenant_scoped():
    with isolated_database() as (sessions, engine, schema):
        role_name = f"sx_runtime_{uuid.uuid4().hex[:16]}"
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
            connection.execute(text(f'CREATE ROLE "{role_name}" NOLOGIN'))
            connection.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO "{role_name}"'))
            connection.execute(text(
                f'GRANT SELECT ON operator_identities, tenant_operator_memberships, '
                f'tenant_operator_role_grants TO "{role_name}"'
            ))

        try:
            with sessions.begin() as db:
                db.execute(text(f'SET LOCAL ROLE "{role_name}"'))
                context = resolve_operator_context(
                    db,
                    principal=principal,
                    tenant_id="tenant-a",
                    required_roles=frozenset({"viewer", "responder", "manager"}),
                )
                assert context.operator_id == operator_id
                assert context.tenant_id == "tenant-a"
                assert context.roles == frozenset({"viewer"})
                assert db.scalar(text("SELECT current_user")) == role_name

                # Once a tenant context is established, even this multi-tenant
                # operator sees rows only for the selected tenant.
                memberships = db.scalars(select(TenantOperatorMembership)).all()
                assert {row.tenant_id for row in memberships} == {"tenant-a"}
                grants = db.scalars(select(TenantOperatorRoleGrant)).all()
                assert {(row.tenant_id, row.role) for row in grants} == {
                    ("tenant-a", "viewer"), ("tenant-a", "responder")
                }

            # tenant_admin by itself is intentionally not an incident role.
            with sessions.begin() as db:
                db.execute(text(f'SET LOCAL ROLE "{role_name}"'))
                with pytest.raises(OperatorAccessDenied, match="lacks an explicit role"):
                    resolve_operator_context(
                        db,
                        principal=principal,
                        tenant_id="tenant-b",
                        required_roles=frozenset({"viewer", "responder", "manager"}),
                    )

            # No operator or tenant GUC means FORCE RLS returns no membership data.
            with sessions.begin() as db:
                db.execute(text(f'SET LOCAL ROLE "{role_name}"'))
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
            with engine.begin() as connection:
                connection.execute(text(f'DROP OWNED BY "{role_name}"'))
                connection.execute(text(f'DROP ROLE "{role_name}"'))
