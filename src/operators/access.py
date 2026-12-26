"""Tenant membership lookup and explicit role authorization."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from src.db.models import OperatorIdentity, TenantOperatorMembership, TenantOperatorRoleGrant
from src.operators.identity import OperatorPrincipal

RUNTIME_PROTECTED_TABLES = (
    "operator_identities",
    "operator_access_events",
    "tenant_operator_memberships",
    "tenant_operator_role_grants",
    "incident_service_identities",
    "tenant_incident_service_grants",
    "incidents",
    "incident_case_links",
    "incident_events",
    "operator_sessions",
)

# These tables have migration-installed triggers that enforce immutable history
# or lifecycle/audit invariants. Ordinary mutable queue and projection tables are
# intentionally excluded. Their owners must remain the dedicated migrator role so
# the runtime cannot alter, disable, or replace the integrity triggers.
MIGRATOR_OWNED_INTEGRITY_TABLES = (
    "voice_events",
    "policy_versions",  # active/retired definitions protected; drafts are mutable
    "evaluation_runs",
    "structured_facts",
    "producer_credentials",
    "conversation_evaluation_replays",
    "conversation_evaluation_replay_facts",
    "finding_occurrences",
    "finding_case_events",
    "risk_model_versions",
    "risk_model_approval_events",
    "risk_score_snapshots",
    "operator_identities",
    "tenant_operator_memberships",
    "tenant_operator_role_grants",
    "operator_access_events",
    "incident_service_identities",
    "tenant_incident_service_grants",
    "incidents",  # lifecycle and cross-row invariant triggers
    "incident_case_links",  # identity/deactivation and link invariant triggers
    "incident_events",
)

# Serial sequences backing the trigger-protected tables above. UUID/text-keyed
# protected tables have no sequences and are intentionally absent here.
MIGRATOR_OWNED_INTEGRITY_SEQUENCES = (
    "voice_events_id_seq",
    "evaluation_runs_id_seq",
    "structured_facts_id_seq",
    "finding_case_events_id_seq",
    "risk_model_approval_events_id_seq",
    "risk_score_snapshots_id_seq",
    "tenant_operator_role_grants_id_seq",
    "operator_access_events_id_seq",
    "tenant_incident_service_grants_id_seq",
    "incidents_id_seq",
    "incident_case_links_id_seq",
    "incident_events_id_seq",
)

# Only migration-installed trigger functions enforcing lifecycle, append-only,
# audit, or cross-row invariants are protected. Each pair is an expected
# function-to-relation attachment; unrelated public functions are not included.
MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS = (
    ("sentinelx_reject_voice_event_mutation", "voice_events"),
    ("sentinelx_guard_policy_version_update", "policy_versions"),
    ("sentinelx_reject_evaluation_run_mutation", "evaluation_runs"),
    ("sentinelx_reject_structured_fact_mutation", "structured_facts"),
    ("sentinelx_protect_producer_credential", "producer_credentials"),
    ("sentinelx_reject_conversation_replay_mutation", "conversation_evaluation_replays"),
    ("sentinelx_reject_conversation_replay_mutation", "conversation_evaluation_replay_facts"),
    ("sentinelx_reject_finding_history_mutation", "finding_occurrences"),
    ("sentinelx_reject_finding_history_mutation", "finding_case_events"),
    ("sentinelx_reject_risk_history_mutation", "risk_model_versions"),
    ("sentinelx_reject_risk_history_mutation", "risk_model_approval_events"),
    ("sentinelx_reject_risk_history_mutation", "risk_score_snapshots"),
    ("guard_operator_identities", "operator_identities"),
    ("guard_operator_identities_no_delete", "operator_identities"),
    ("guard_tenant_operator_memberships", "tenant_operator_memberships"),
    ("guard_tenant_operator_memberships_no_delete", "tenant_operator_memberships"),
    ("guard_tenant_operator_role_grants", "tenant_operator_role_grants"),
    ("guard_tenant_operator_role_grants_update", "tenant_operator_role_grants"),
    ("guard_operator_access_events", "operator_access_events"),
    ("guard_operator_access_events_no_update", "operator_access_events"),
    ("guard_incident_service_identities", "incident_service_identities"),
    ("guard_incident_service_identities_no_delete", "incident_service_identities"),
    ("guard_tenant_incident_service_grants", "tenant_incident_service_grants"),
    ("guard_tenant_incident_service_grants_update", "tenant_incident_service_grants"),
    ("guard_incidents_update", "incidents"),
    ("guard_incidents_no_delete", "incidents"),
    ("guard_incident_case_links_update", "incident_case_links"),
    ("guard_incident_case_links_no_delete", "incident_case_links"),
    ("guard_incident_events_append_only", "incident_events"),
    ("check_incident_active_case_link", "incidents"),
    ("check_incident_active_case_link", "incident_case_links"),
    ("check_incident_audit_event", "incidents"),
)


class OperatorAccessDenied(Exception):
    """The verified principal has no active membership or required role."""


class UnsafeRuntimeDatabaseRole(Exception):
    """The connection is a superuser, BYPASSRLS role, or protected-table owner."""


class UnsafeIntegrityObjectOwnership(Exception):
    """A trigger-protected integrity table is missing or not migrator-owned."""


@dataclass(frozen=True, slots=True)
class OperatorContext:
    principal: OperatorPrincipal
    operator_id: UUID
    tenant_id: str
    roles: frozenset[str]


def require_safe_runtime_role(
    db: Session,
    *,
    protected_tables: tuple[str, ...] = RUNTIME_PROTECTED_TABLES,
    protected_schema: str = "public",
    expected_role: str | None = None,
) -> None:
    """Fail closed if RLS could be bypassed by the active database role."""
    role = db.execute(
        text(
            "SELECT r.rolname, r.rolcanlogin, r.rolsuper, r.rolcreatedb, "
            "r.rolcreaterole, r.rolinherit, r.rolreplication, r.rolbypassrls, "
            "has_schema_privilege(current_user, :schema, 'CREATE') AS schema_create, "
            "has_database_privilege(current_user, current_database(), 'CREATE') AS database_create, "
            "has_database_privilege(current_user, current_database(), 'TEMP') AS database_temp, "
            "EXISTS (SELECT 1 FROM pg_auth_members m WHERE "
            "m.member = r.oid OR m.roleid = r.oid) AS has_memberships "
            "FROM pg_roles r WHERE r.rolname = current_user"
        ),
        {"schema": protected_schema},
    ).mappings().one_or_none()
    if role is None:
        raise UnsafeRuntimeDatabaseRole("runtime database role is unavailable")
    if expected_role is not None and role["rolname"] != expected_role:
        raise UnsafeRuntimeDatabaseRole(
            f"application database connection must use role {expected_role}"
        )
    if (
        not role["rolcanlogin"]
        or role["rolsuper"]
        or role["rolcreatedb"]
        or role["rolcreaterole"]
        or role["rolinherit"]
        or role["rolreplication"]
        or role["rolbypassrls"]
        or role["has_memberships"]
    ):
        raise UnsafeRuntimeDatabaseRole("application database role has unsafe attributes or memberships")
    if role["schema_create"] or role["database_create"] or role["database_temp"]:
        raise UnsafeRuntimeDatabaseRole("application database role has schema or database creation privileges")

    for table in protected_tables:
        table_owner = db.scalar(
            text(
                "SELECT pg_get_userbyid(relowner) FROM pg_class "
                "WHERE oid = to_regclass(:table_name)"
            ),
            {"table_name": f"{protected_schema}.{table}"},
        )
        if table_owner is None or table_owner == role["rolname"]:
            raise UnsafeRuntimeDatabaseRole(
                f"runtime database role owns or cannot resolve protected table {table}"
            )

    owned_relation = db.execute(
        text(
            "SELECT c.relname, c.relkind FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = :schema AND c.relowner = "
            "(SELECT oid FROM pg_roles WHERE rolname = current_user) "
            "AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f', 'i', 'I') LIMIT 1"
        ),
        {"schema": protected_schema},
    ).mappings().one_or_none()
    if owned_relation is not None:
        raise UnsafeRuntimeDatabaseRole(
            f"application database role owns public relation {owned_relation['relname']}"
        )


def require_migrator_owned_integrity_tables(
    db: Session,
    *,
    tables: tuple[str, ...] = MIGRATOR_OWNED_INTEGRITY_TABLES,
    sequences: tuple[str, ...] = MIGRATOR_OWNED_INTEGRITY_SEQUENCES,
    trigger_functions: tuple[tuple[str, str], ...] = MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS,
    schema: str = "public",
    expected_owner: str = "sentinelx_migrator",
) -> None:
    """Fail closed unless every trigger-protected table belongs to the migrator."""
    role = db.execute(
        text(
            "SELECT rolname, rolsuper, rolbypassrls FROM pg_roles "
            "WHERE rolname = :owner"
        ),
        {"owner": expected_owner},
    ).mappings().one_or_none()
    if role is None or role["rolsuper"] or role["rolbypassrls"]:
        raise UnsafeIntegrityObjectOwnership(
            "expected non-superuser migrator role is missing or unsafe"
        )

    relations = db.execute(
        text(
            "SELECT requested.name, c.relkind, pg_get_userbyid(c.relowner) AS owner "
            "FROM unnest(CAST(:table_names AS text[])) AS requested(name) "
            "LEFT JOIN pg_class c ON c.oid = to_regclass(format('%I.%I', CAST(:schema AS text), requested.name))"
        ),
        {"table_names": list(tables), "schema": schema},
    ).mappings().all()
    for relation in relations:
        if relation["relkind"] not in {"r", "p"} or relation["owner"] != expected_owner:
            raise UnsafeIntegrityObjectOwnership(
                f"integrity table {relation['name']} must be owned by {expected_owner}"
            )

    sequences = db.execute(
        text(
            "SELECT requested.name, c.relkind, pg_get_userbyid(c.relowner) AS owner "
            "FROM unnest(CAST(:sequence_names AS text[])) AS requested(name) "
            "LEFT JOIN pg_class c ON c.oid = to_regclass(format('%I.%I', CAST(:schema AS text), requested.name))"
        ),
        {"sequence_names": list(sequences), "schema": schema},
    ).mappings().all()
    for sequence in sequences:
        if sequence["relkind"] != "S" or sequence["owner"] != expected_owner:
            raise UnsafeIntegrityObjectOwnership(
                f"integrity sequence {sequence['name']} must be owned by {expected_owner}"
            )

    trigger_functions = db.execute(
        text(
            "WITH expected(function_name, relation_name) AS ("
            "SELECT * FROM unnest(CAST(:function_names AS text[]), CAST(:relation_names AS text[]))"
            ") SELECT expected.function_name, expected.relation_name, "
            "pg_get_userbyid(p.proowner) AS owner, t.tgname AS trigger_name, "
            "(t.oid IS NOT NULL) AS attached_to_expected_relation "
            "FROM expected "
            "LEFT JOIN pg_proc p ON p.pronamespace = to_regnamespace(:schema) "
            "AND p.proname = expected.function_name AND p.pronargs = 0 AND p.prokind = 'f' "
            "LEFT JOIN pg_class c ON c.oid = to_regclass(format('%I.%I', CAST(:schema AS text), expected.relation_name)) "
            "LEFT JOIN pg_trigger t ON t.tgfoid = p.oid AND t.tgrelid = c.oid AND NOT t.tgisinternal "
            "AND t.tgenabled IN ('O', 'A') "
            # tgtype 27 = ROW | BEFORE | UPDATE | DELETE, without WHEN or UPDATE OF filters.
            "AND (expected.function_name <> 'sentinelx_reject_voice_event_mutation' OR "
            "(t.tgtype = 27 AND t.tgqual IS NULL AND t.tgattr::text = ''))"
        ),
        {
            "function_names": [pair[0] for pair in trigger_functions],
            "relation_names": [pair[1] for pair in trigger_functions],
            "schema": schema,
        },
    ).mappings().all()
    for trigger_function in trigger_functions:
        if (
            trigger_function["owner"] != expected_owner
            or not trigger_function["attached_to_expected_relation"]
        ):
            raise UnsafeIntegrityObjectOwnership(
                "protected trigger function "
                f"{trigger_function['function_name']} on {trigger_function['relation_name']} "
                f"must be enabled, attached and owned by {expected_owner}"
            )


def resolve_operator_context(
    db: Session,
    *,
    principal: OperatorPrincipal,
    tenant_id: str,
    required_roles: frozenset[str],
    protected_tables: tuple[str, ...] = RUNTIME_PROTECTED_TABLES,
    protected_schema: str = "public",
) -> OperatorContext:
    """Resolve an active membership and set transaction-local RLS context.

    The verified issuer/subject identifies the operator. The requested tenant is
    considered only after resolving that identity, and RLS must confirm a stored
    membership before app.tenant_id is set.
    """
    tenant_id = tenant_id.strip()
    if not tenant_id:
        raise OperatorAccessDenied("tenant membership is required")
    if not required_roles:
        raise ValueError("at least one required role must be provided")

    require_safe_runtime_role(
        db, protected_tables=protected_tables, protected_schema=protected_schema
    )
    identity = db.scalar(
        select(OperatorIdentity).where(
            OperatorIdentity.issuer == principal.issuer,
            OperatorIdentity.subject == principal.subject,
            OperatorIdentity.is_active.is_(True),
            OperatorIdentity.revoked_at.is_(None),
        )
    )
    if identity is None:
        raise OperatorAccessDenied("operator identity is not provisioned")

    db.execute(
        text("SELECT set_config('app.operator_id', :operator_id, true)"),
        {"operator_id": str(identity.operator_id)},
    )
    membership = db.scalar(
        select(TenantOperatorMembership).where(
            TenantOperatorMembership.tenant_id == tenant_id,
            TenantOperatorMembership.operator_id == identity.operator_id,
            TenantOperatorMembership.is_active.is_(True),
            TenantOperatorMembership.revoked_at.is_(None),
        )
    )
    if membership is None:
        raise OperatorAccessDenied("operator has no active membership for this tenant")

    role_rows = db.scalars(
        select(TenantOperatorRoleGrant.role).where(
            TenantOperatorRoleGrant.tenant_id == tenant_id,
            TenantOperatorRoleGrant.operator_id == identity.operator_id,
            TenantOperatorRoleGrant.revoked_at.is_(None),
        )
    ).all()
    roles = frozenset(role_rows)
    if not roles.intersection(required_roles):
        raise OperatorAccessDenied("operator lacks an explicit role for this operation")

    db.execute(
        text("SELECT set_config('app.tenant_id', :tenant_id, true)"),
        {"tenant_id": tenant_id},
    )
    return OperatorContext(
        principal=principal,
        operator_id=identity.operator_id,
        tenant_id=tenant_id,
        roles=roles,
    )
