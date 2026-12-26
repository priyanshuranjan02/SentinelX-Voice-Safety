"""Static checks for least-privilege PostgreSQL bootstrap SQL.

These assertions verify grant-script structure and migration/model references;
they do not prove PostgreSQL authorization or RLS behavior.
"""

from pathlib import Path
import re
from dataclasses import dataclass

import pytest

from sqlalchemy import Integer

from src.db.models import Base
from src.operators.access import (
    MIGRATOR_OWNED_INTEGRITY_SEQUENCES,
    MIGRATOR_OWNED_INTEGRITY_TABLES,
    MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS,
)


ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class ACLStatement:
    action: str
    privilege: str
    object_type: str
    object_name: str
    grantee: str
    columns: tuple[str, ...] = ()


def _split_acl_list(value: str) -> list[str]:
    """Split comma-separated ACL items while respecting parentheses and quotes."""
    items: list[str] = []
    start = depth = 0
    quote: str | None = None
    index = 0
    while index < len(value):
        char = value[index]
        if quote:
            if char == quote:
                if index + 1 < len(value) and value[index + 1] == quote:
                    index += 1
                else:
                    quote = None
        elif char in {'"', "'"}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            items.append(value[start:index].strip())
            start = index + 1
        index += 1
    tail = value[start:].strip()
    if tail:
        items.append(tail)
    return items


def _normalize_identifier(value: str) -> str:
    return value.strip().replace('"', "").lower()


def _parse_privileges(value: str) -> list[tuple[str, tuple[str, ...]]]:
    value = re.sub(r"^GRANT\s+OPTION\s+FOR\s+", "", value.strip(), flags=re.I)
    result = []
    for item in _split_acl_list(value):
        item = re.sub(r"\s+", " ", item).strip()
        match = re.fullmatch(r"([A-Z ]+?)(?:\s*\((.*?)\))?", item, flags=re.I)
        if not match:
            raise AssertionError(f"unrecognized privilege syntax in static ACL parser: {item}")
        privilege = re.sub(r"\s+", " ", match.group(1).strip().upper())
        if privilege == "ALL PRIVILEGES":
            privilege = "ALL"
        columns = tuple(_normalize_identifier(column) for column in _split_acl_list(match.group(2))) if match.group(2) else ()
        result.append((privilege, columns))
    return result


def _parse_acl_statements(sql: str) -> list[ACLStatement]:
    """Parse explicit GRANT/REVOKE and ALTER DEFAULT PRIVILEGES ACL clauses.

    This intentionally handles the repository's SQL subset; it is a static
    assertion helper, not a PostgreSQL parser or effective-privilege evaluator.
    """
    sql = re.sub(r"--[^\n]*", "", sql)
    statements: list[ACLStatement] = []
    default_pattern = re.compile(
        r"ALTER\s+DEFAULT\s+PRIVILEGES\b.*?\b(GRANT|REVOKE)\s+(.*?)\s+ON\s+"
        r"(TABLES|SEQUENCES|FUNCTIONS|ROUTINES|TYPES|SCHEMAS)\s+(TO|FROM)\s+([^;]+);",
        re.I | re.S,
    )
    default_spans = []
    for match in default_pattern.finditer(sql):
        default_spans.append(match.span())
        action, privileges, object_type, _recipient_keyword, grantees = match.groups()
        grantees = re.sub(r"\s+WITH\s+GRANT\s+OPTION\s*$", "", grantees, flags=re.I)
        for privilege, columns in _parse_privileges(privileges):
            for grantee in _split_acl_list(grantees):
                statements.append(ACLStatement(
                    action.upper(), privilege, f"DEFAULT {object_type.upper()}", "*",
                    _normalize_identifier(grantee), columns,
                ))

    explicit_pattern = re.compile(
        r"\b(GRANT|REVOKE)\s+(.*?)\s+ON\s+(?:(TABLE|SEQUENCE|SCHEMA|DATABASE)\s+)?"
        r"(.*?)\s+(TO|FROM)\s+([^;]+);",
        re.I | re.S,
    )
    for match in explicit_pattern.finditer(sql):
        if any(start <= match.start() < end for start, end in default_spans):
            continue
        action, privileges, object_type, objects, _recipient_keyword, grantees = match.groups()
        object_type = (object_type or "TABLE").upper()
        grantees = re.sub(r"\s+WITH\s+GRANT\s+OPTION\s*$", "", grantees, flags=re.I)
        for privilege, columns in _parse_privileges(privileges):
            for object_name in _split_acl_list(objects):
                for grantee in _split_acl_list(grantees):
                    statements.append(ACLStatement(
                        action.upper(), privilege, object_type,
                        _normalize_identifier(object_name), _normalize_identifier(grantee), columns,
                    ))
    return statements


def _runtime_admin_write_violations(sql: str) -> list[ACLStatement]:
    sensitive_tables = {
        "public.producer_credentials", "public.policy_identities", "public.policy_versions",
        "public.risk_model_versions", "public.risk_model_approval_events",
    }
    forbidden = {"INSERT", "UPDATE", "ALL"}
    return [
        acl for acl in _parse_acl_statements(sql)
        if acl.action == "GRANT"
        and acl.grantee in {"sentinelx_runtime", "public"}
        and acl.privilege in forbidden
        and (
            (acl.object_type == "TABLE" and acl.object_name in sensitive_tables)
            or acl.object_type == "DEFAULT TABLES"
        )
    ]


def _assert_admin_script_acl(sql: str, role: str, expected: set[tuple[str, str, str, tuple[str, ...]]]) -> None:
    acls = _parse_acl_statements(sql)
    actual = {
        (acl.privilege, acl.object_type, acl.object_name, acl.columns)
        for acl in acls if acl.action == "GRANT" and acl.grantee == role
    }
    assert actual == expected
    assert all(acl.grantee == role for acl in acls if acl.action == "GRANT")


def _assert_no_admin_dangerous_privileges(sql: str, role: str) -> None:
    prohibited = {"ALL", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
    for acl in _parse_acl_statements(sql):
        if acl.action != "GRANT" or acl.grantee != role:
            continue
        assert acl.privilege not in prohibited
        assert not (acl.object_type == "SCHEMA" and acl.privilege == "CREATE")


def _grants(sql: str, privilege: str, grantee: str) -> set[str]:
    # Preserve the helper's historical exact-grant grouping semantics for the
    # existing assertions; new security assertions use the ACL parser above.
    matches = re.findall(
        rf"GRANT\s+{re.escape(privilege)}\s+ON\s+TABLE\s+(.*?)\s+TO\s+{grantee}\s*;",
        sql,
        flags=re.IGNORECASE | re.DOTALL,
    )
    return {
        item.strip().removeprefix("public.")
        for match in matches
        for item in match.replace("\n", " ").split(",")
    }


def _sequence_grants(sql: str, grantee: str) -> set[str]:
    return {
        acl.object_name.removeprefix("public.")
        for acl in _parse_acl_statements(sql)
        if acl.action == "GRANT" and acl.privilege == "USAGE"
        and acl.object_type == "SEQUENCE" and acl.grantee == grantee.lower()
    }


def test_failed_psql_preconditions_raise_sql_exceptions():
    scripts = ROOT / "scripts"
    grants = {p.name for p in scripts.glob("postgres-grant-*.sql")}
    normalizer = "postgres-normalize-application-acls.sql"
    assertion = "postgres-assert-application-acls.sql"
    database_guards = grants | {
        normalizer, "postgres-check-role-security.sql", "postgres-create-roles.sql",
        "postgres-transition-ownership.sql",
    }
    for path in scripts.glob("postgres-*.sql"):
        sql = path.read_text()
        assert not re.search(r"(?m)^\s*\\q(?:uit)?\b", sql), path
        if path.name not in database_guards | {assertion}:
            continue
        guards = []
        if path.name in database_guards:
            guards.extend([":{?database_name}", ":sentinelx_target_database_matches"])
            assert "current_database() = :'database_name' AS sentinelx_target_database_matches \\gset" in sql
        if path.name in {normalizer, assertion}:
            guards.append(":{?application_role}")
        pos = sql.index(r"\set ON_ERROR_STOP on")
        if path.name in grants | {normalizer, "postgres-create-roles.sql"}:
            pos = sql.index("SAVEPOINT sentinelx_acl_atomic;", pos)
            pos = sql.index("RELEASE SAVEPOINT sentinelx_acl_atomic;", pos)
        for guard in guards:
            pos = sql.index(f"\\if {guard}\n", pos)
            failure = sql[pos:].split(r"\endif", 1)[0].split(r"\else", 1)[1].strip()
            assert re.fullmatch(r"DO \$guard\$ BEGIN RAISE EXCEPTION '[^']+'; END \$guard\$;", failure), path


def test_database_name_is_explicit_safely_quoted_and_guarded():
    sql = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    assert "current_database() = :'database_name'" in sql
    assert 'ON DATABASE :"database_name"' in sql
    assert "ON DATABASE sentinelx" not in sql
    assert "\\if :{?database_name}" in sql
    assert "connected database does not match database_name" in sql
    assert "PASSWORD" not in sql


def test_migrator_and_runtime_role_boundaries_are_separate():
    create_sql = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    runtime_sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    for role_name in (
        "sentinelx_migrator", "sentinelx_runtime", "sentinelx_api", "sentinelx_provisioner",
        "sentinelx_credential_issuer", "sentinelx_policy_admin", "sentinelx_risk_admin",
    ):
        assert role_name in create_sql
    assert "CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS" in create_sql
    assert "pg_auth_members" in create_sql
    assert "NOBYPASSRLS" in create_sql
    assert "GRANT USAGE, CREATE ON SCHEMA public TO sentinelx_migrator" in create_sql
    assert "CREATE ON SCHEMA public TO sentinelx_runtime" not in create_sql
    assert "REVOKE ALL PRIVILEGES ON TABLES FROM sentinelx_api, sentinelx_runtime" in create_sql
    assert "GRANT INSERT, UPDATE, DELETE ON TABLES" not in create_sql + runtime_sql
    assert not re.search(r"GRANT\s+[^;]*\b(ALL|CREATE|TRUNCATE|REFERENCES|TRIGGER)\b[^;]*TO sentinelx_runtime", runtime_sql, re.I)
    assert "GRANT DELETE ON TABLE public.finding_cases" not in runtime_sql
    assert "GRANT DELETE ON TABLE public.voice_events" not in runtime_sql
    assert "GRANT SELECT ON SEQUENCE" not in runtime_sql

    granted_tables = set().union(*(
        _grants(runtime_sql, privilege, "sentinelx_runtime")
        for privilege in ("SELECT", "INSERT", "INSERT, UPDATE", "DELETE")
    ))
    assert granted_tables <= set(Base.metadata.tables)
    migration_sql = "\n".join(
        path.read_text()
        for path in (ROOT / "migrations/alembic/versions").glob("*.py")
    )
    migrated_tables = set(re.findall(r'op\.create_table\(\s*"([a-z0-9_]+)"', migration_sql))
    assert granted_tables <= migrated_tables


def test_administrative_roles_are_created_with_restricted_attributes_and_no_memberships():
    sql = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    assert "CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS" in sql
    assert "pg_auth_members" in sql
    assert "roleid = (SELECT oid FROM pg_roles WHERE rolname = role_name)" in sql
    assert "member = (SELECT oid FROM pg_roles WHERE rolname = role_name)" in sql
    for role in (
        "sentinelx_api", "sentinelx_credential_issuer", "sentinelx_policy_admin", "sentinelx_risk_admin",
    ):
        assert f"'{role}'" in sql
        assert role in sql.split("GRANT CONNECT ON DATABASE", 1)[1]
        assert role in sql.split("GRANT USAGE ON SCHEMA public TO", 1)[1]
    roles = {
        "sentinelx_migrator", "sentinelx_runtime", "sentinelx_api", "sentinelx_provisioner",
        "sentinelx_credential_issuer", "sentinelx_policy_admin", "sentinelx_risk_admin",
    }
    acls = _parse_acl_statements(sql)
    assert {acl.grantee for acl in acls if acl.action == "GRANT"} == roles
    assert not any(acl.action == "GRANT" and acl.grantee == "public" for acl in acls)
    assert {
        (acl.privilege, acl.object_type, acl.object_name, acl.grantee)
        for acl in acls if acl.action == "GRANT"
    } == {
        ("CONNECT", "DATABASE", ":database_name", role) for role in roles
    } | {
        ("CREATE", "SCHEMA", "public", "sentinelx_migrator"),
        ("USAGE", "SCHEMA", "public", "sentinelx_migrator"),
    } | {
        ("USAGE", "SCHEMA", "public", role)
        for role in roles - {"sentinelx_migrator"}
    }
    default_revokes = {
        (acl.action, acl.privilege, acl.object_type, acl.object_name, acl.grantee)
        for acl in acls
    }
    for role in ("sentinelx_api", "sentinelx_runtime"):
        assert ("REVOKE", "ALL", "DEFAULT TABLES", "*", role) in default_revokes
        assert ("REVOKE", "ALL", "DEFAULT SEQUENCES", "*", role) in default_revokes
    assert "ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public" in sql
    assert "REVOKE ALL PRIVILEGES ON TABLES FROM sentinelx_api, sentinelx_runtime" in sql
    assert "REVOKE ALL PRIVILEGES ON SEQUENCES FROM sentinelx_api, sentinelx_runtime" in sql


def test_operator_session_privileges_are_api_only_and_column_scoped():
    create_sql = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    runtime_sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    api_sql = (ROOT / "scripts/postgres-grant-api.sql").read_text()
    assert "REVOKE ALL PRIVILEGES ON TABLE public.operator_sessions FROM sentinelx_runtime" in runtime_sql
    runtime_acl = _parse_acl_statements(runtime_sql)
    assert not any(
        acl.action == "GRANT" and acl.object_name == "public.operator_sessions"
        for acl in runtime_acl
    )
    assert "REVOKE ALL PRIVILEGES (" in runtime_sql
    runtime_column_revoke = runtime_sql.split(
        "REVOKE ALL PRIVILEGES (", 1
    )[1].split(") ON TABLE public.operator_sessions FROM sentinelx_runtime", 1)[0]
    assert set(_normalize_identifier(value) for value in _split_acl_list(runtime_column_revoke)) == {
        "session_id", "cookie_hash", "issuer", "subject", "workos_session_id",
        "access_token_encrypted", "refresh_token_encrypted", "csrf_hash",
        "created_at", "last_seen_at", "expires_at", "revoked_at",
    }
    api_acl = _parse_acl_statements(api_sql)
    session_grants = {
        (acl.privilege, acl.object_type, acl.object_name, acl.columns)
        for acl in api_acl
        if acl.action == "GRANT" and acl.grantee == "sentinelx_api"
        and acl.object_name == "public.operator_sessions"
    }
    assert session_grants == {
        ("SELECT", "TABLE", "public.operator_sessions", ()),
        ("INSERT", "TABLE", "public.operator_sessions", ()),
        ("UPDATE", "TABLE", "public.operator_sessions", (
            "access_token_encrypted", "refresh_token_encrypted", "last_seen_at", "revoked_at",
        )),
    }
    assert not any(
        acl.action == "GRANT" and acl.grantee == "public"
        and acl.object_name == "public.operator_sessions"
        for acl in api_acl
    )
    assert "REVOKE ALL PRIVILEGES ON TABLE public.operator_sessions FROM sentinelx_api, PUBLIC" in api_sql
    assert "sentinelx_api" in create_sql
    # API receives only routes' data tables, not projector queues/history writes.
    prohibited = {
        "public.processing_receipts", "public.consumer_dead_letters",
        "public.finding_generation_jobs", "public.risk_generation_jobs",
        "public.risk_score_snapshots",
    }
    assert not any(
        acl.action == "GRANT" and acl.grantee == "sentinelx_api"
        and acl.privilege in {"INSERT", "UPDATE", "DELETE", "ALL"}
        and acl.object_name in prohibited
        for acl in api_acl
    )


def test_runtime_keeps_reads_but_loses_administrative_writes():
    sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    administrative_tables = {
        "producer_credentials", "policy_identities", "policy_versions",
        "risk_model_versions", "risk_model_approval_events",
    }
    assert administrative_tables - {"policy_identities"} <= _grants(sql, "SELECT", "sentinelx_runtime")
    runtime_dml = set().union(*(
        _grants(sql, privilege, "sentinelx_runtime")
        for privilege in ("INSERT", "INSERT, UPDATE", "UPDATE", "DELETE")
    ))
    assert administrative_tables.isdisjoint(runtime_dml)
    assert "REVOKE INSERT, UPDATE ON TABLE public.producer_credentials FROM sentinelx_runtime;" in sql
    assert "REVOKE INSERT, UPDATE ON TABLE public.policy_identities, public.policy_versions FROM sentinelx_runtime;" in sql
    assert "REVOKE INSERT, UPDATE ON TABLE public.risk_model_versions FROM sentinelx_runtime;" in sql
    assert "REVOKE INSERT ON TABLE public.risk_model_approval_events FROM sentinelx_runtime;" in sql
    assert "REVOKE DELETE ON TABLE public.finding_cases FROM sentinelx_runtime;" in sql
    assert "risk_model_approval_events_id_seq" not in _sequence_grants(sql, "sentinelx_runtime")
    assert "REVOKE USAGE ON SEQUENCE public.risk_model_approval_events_id_seq FROM sentinelx_runtime" in sql
    acls = _parse_acl_statements(sql)
    assert {acl.grantee for acl in acls if acl.action == "GRANT"} == {"sentinelx_runtime"}
    assert not any(
        acl.action == "GRANT" and acl.privilege in {"DELETE", "ALL"}
        and acl.object_name == "public.finding_cases" and acl.grantee == "sentinelx_runtime"
        for acl in acls
    )
    assert {
        (acl.action, acl.privilege, acl.object_type, acl.object_name)
        for acl in acls if acl.action == "REVOKE"
    } >= {
        ("REVOKE", "INSERT", "TABLE", "public.producer_credentials"),
        ("REVOKE", "UPDATE", "TABLE", "public.producer_credentials"),
        ("REVOKE", "INSERT", "TABLE", "public.policy_identities"),
        ("REVOKE", "UPDATE", "TABLE", "public.policy_identities"),
        ("REVOKE", "INSERT", "TABLE", "public.policy_versions"),
        ("REVOKE", "UPDATE", "TABLE", "public.policy_versions"),
        ("REVOKE", "INSERT", "TABLE", "public.risk_model_versions"),
        ("REVOKE", "UPDATE", "TABLE", "public.risk_model_versions"),
        ("REVOKE", "INSERT", "TABLE", "public.risk_model_approval_events"),
        ("REVOKE", "USAGE", "SEQUENCE", "public.risk_model_approval_events_id_seq"),
        ("REVOKE", "DELETE", "TABLE", "public.finding_cases"),
    }


def test_api_column_update_allowlist_and_legacy_acl_reconciliation():
    sql = (ROOT / "scripts/postgres-grant-api.sql").read_text()
    normalizer = (ROOT / "scripts/postgres-normalize-application-acls.sql").read_text()
    acls = _parse_acl_statements(sql)
    expected_updates = {
        "public.conversations": {
            "status", "first_sequence_no", "last_sequence_no", "updated_at",
        },
        "public.incidents": {
            "status", "assignee_operator_id", "version", "first_acknowledged_at",
            "first_investigated_at", "updated_at",
        },
        "public.incident_case_links": {"unlinked_at"},
    }
    actual_updates = {
        name: set()
        for name in expected_updates
    }
    for acl in acls:
        if acl.action == "GRANT" and acl.grantee == "sentinelx_api" and acl.object_name in expected_updates:
            if acl.privilege == "UPDATE":
                assert acl.columns, f"{acl.object_name} must not receive table-wide UPDATE"
                actual_updates[acl.object_name].update(acl.columns)
    assert actual_updates == expected_updates
    assert {
        acl.object_name
        for acl in acls
        if acl.action == "GRANT" and acl.grantee == "sentinelx_api"
        and acl.privilege == "INSERT" and acl.object_type == "TABLE"
    } >= {"public.conversations", "public.voice_events", "public.outbox_records"}
    assert "conversations_id_seq" not in sql
    assert "public.conversations" not in _sequence_grants(sql, "sentinelx_api")
    assert not any(
        acl.action == "GRANT" and acl.grantee == "sentinelx_api"
        and acl.object_name in expected_updates and acl.privilege == "UPDATE" and not acl.columns
        for acl in acls
    )
    assert not any(
        acl.action == "GRANT" and acl.grantee == "sentinelx_api"
        and acl.object_name in expected_updates and acl.privilege in {"DELETE", "ALL"}
        for acl in acls
    )

    # The script clears table-, column-, sequence-, function-, schema- and
    # database-level legacy direct grants before rebuilding the explicit grants.
    reset_markers = (
        "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %I",
        "FOR relation IN",
        "REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES ON ALL PROCEDURES IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES ON SCHEMA public FROM %I",
        "GRANT USAGE ON SCHEMA public TO %I",
        "REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I",
        "GRANT CONNECT ON DATABASE %I TO %I",
    )
    first_allowlist_grant = sql.index("GRANT SELECT ON TABLE")
    assert all(marker in normalizer for marker in reset_markers)
    assert "\\set application_role sentinelx_api" in sql
    assert "\\ir postgres-normalize-application-acls.sql" in sql
    assert sql.index("postgres-normalize-application-acls.sql") < first_allowlist_grant
    assert "REVOKE ALL PRIVILEGES (" in normalizer
    assert "FROM PUBLIC" in normalizer
    assert "operator_sessions" in sql
    assert "CREATE OR REPLACE" not in sql

    # A simulated legacy ACL is replaced by the grants parsed from the final
    # allowlist; this is static intent coverage, not effective PostgreSQL ACL proof.
    legacy_direct_acl = {
        ("DELETE", "public.conversations", ()),
        ("UPDATE", "public.conversations", ()),
        ("DELETE", "public.operator_sessions", ()),
        ("UPDATE", "public.operator_sessions", ()),
        ("CREATE", "public schema", ()),
    }
    reconciled = set(legacy_direct_acl)
    reconciled.clear()  # represents the script's table/column/schema reset section
    intended = {
        (acl.privilege, acl.object_name, acl.columns)
        for acl in acls
        if acl.action == "GRANT" and acl.grantee == "sentinelx_api"
        and acl.object_type == "TABLE"
    }
    reconciled.update(intended)
    assert not any(item[:2] == ("DELETE", "public.operator_sessions") for item in reconciled)
    assert not any(
        item[:2] == ("UPDATE", table) and not item[2]
        for item in reconciled
        for table in expected_updates
    )
    assert ("SELECT", "public.conversations") in {(item[0], item[1]) for item in reconciled}
    assert ("INSERT", "public.conversations") in {(item[0], item[1]) for item in reconciled}
    assert not any(item[:2] == ("DELETE", "public.conversations") for item in reconciled)


def test_acl_normalizer_handles_column_acls_and_relation_kinds():
    sql = (ROOT / "scripts/postgres-normalize-application-acls.sql").read_text()
    relation_query = re.search(
        r"FOR\s+relation\s+IN\s+SELECT\s+(.*?)\s+FROM\s+pg_class",
        sql,
        flags=re.I | re.S,
    )
    assert relation_query is not None
    selected_fields = re.sub(r"\s+", " ", relation_query.group(1)).lower()
    assert "c.oid" in selected_fields
    assert "as qualified_name" in selected_fields
    assert "c.relkind in ('r', 'p', 'v', 'm', 'f')" in sql.lower()
    assert "REVOKE ALL PRIVILEGES (%s) ON TABLE %s FROM %I" in sql
    assert "REVOKE ALL PRIVILEGES (%s) ON TABLE %s FROM PUBLIC" in sql


def test_bootstrap_checks_ownership_and_effective_create_without_transferring_ownership():
    create_sql = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    api_sql = (ROOT / "scripts/postgres-grant-api.sql").read_text()
    runtime_sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    for sql in (create_sql, api_sql, runtime_sql):
        assert "has_schema_privilege" in sql
        assert "has_database_privilege" in sql
        assert "pg_auth_members" in sql
        assert "c.relowner" in sql
        assert "ALTER TABLE" not in sql
        assert "ALTER SEQUENCE" not in sql


def test_read_only_role_security_check_script_covers_effective_acl_surfaces():
    sql = (ROOT / "scripts/postgres-check-role-security.sql").read_text()
    assert "current_database() = :'database_name'" in sql
    assert "pg_auth_members" in sql
    assert "pg_class" in sql and "pg_namespace" in sql
    assert "has_schema_privilege" in sql and "has_database_privilege" in sql
    assert "operator_sessions" in sql and "has_column_privilege" in sql
    assert "aclexplode" in sql
    assert "pg_default_acl" in sql
    assert "Protected integrity relations" in sql
    assert "Sequences backing protected integrity relations" in sql
    assert "Protected trigger functions and attached relations" in sql
    assert "Effective application-role privileges on public relations" in sql
    assert "Effective application-role column privileges" in sql
    assert "Effective application-role sequence and routine privileges" in sql
    assert "Explicit ACL entries for application roles and PUBLIC" in sql
    assert "SELECT objects.object_type, objects.object_name, names.grantee," in sql
    assert "Explicit schema ACL entries for PUBLIC and application roles" in sql
    assert "Explicit database ACL entries for PUBLIC and application roles" in sql
    assert "Explicit column ACL entries for PUBLIC and application roles on public relations" in sql
    assert "n.nspacl" in sql and "d.datacl" in sql and "a.attacl" in sql
    normalized_sql = re.sub(r"\s+", " ", sql)
    assert "array_dims(original_acl) AS original_dimensions" in normalized_sql
    assert "array_dims(flattened_acl) AS flattened_dimensions" in normalized_sql
    assert "original_acl AS original_acl_value" in normalized_sql
    assert "WHERE array_ndims(original_acl) IS DISTINCT FROM 1" in normalized_sql
    assert "CROSS JOIN LATERAL unnest(a.attacl) AS column_acl(acl_item)" in normalized_sql
    assert "CROSS JOIN LATERAL aclexplode(ARRAY[column_acl.acl_item]) acl" in normalized_sql
    assert "COALESCE(a.attacl" not in normalized_sql
    assert "a.attnum > 0 AND NOT a.attisdropped" in sql
    assert "acldefault('n', n.nspowner)" in sql
    assert "acldefault('d', d.datdba)" in sql
    assert "has_function_privilege" in sql and "has_sequence_privilege" in sql
    assert "owned_by_application_role" in sql
    for table in MIGRATOR_OWNED_INTEGRITY_TABLES:
        assert f"'{table}'" in sql
    for sequence in MIGRATOR_OWNED_INTEGRITY_SEQUENCES:
        assert f"'{sequence}'" in sql
    incorrect_function_pairs = {
        ("guard_operator_access_events_no_delete", "operator_access_events"),
        ("guard_tenant_incident_service_grants_no_delete", "tenant_incident_service_grants"),
    }
    for function, relation in set(MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS) - incorrect_function_pairs:
        assert f"('{function}', '{relation}')" in sql
    assert "('guard_operator_access_events', 'operator_access_events')" in sql
    assert "('guard_tenant_incident_service_grants', 'tenant_incident_service_grants')" in sql
    protected_values = sql.split("WITH protected(function_name, relation_name) AS (", 1)[1].split("\n)\nSELECT", 1)[0]
    protected_pairs = re.findall(r"\('([^']+)', '([^']+)'\)", protected_values)
    assert len(protected_pairs) == len(set(protected_pairs))
    assert protected_pairs.count(("guard_operator_access_events", "operator_access_events")) == 1
    assert protected_pairs.count(("guard_tenant_incident_service_grants", "tenant_incident_service_grants")) == 1
    assert "('guard_operator_access_events_no_delete', 'operator_access_events')" not in sql
    assert "('guard_tenant_incident_service_grants_no_delete', 'tenant_incident_service_grants')" not in sql
    assert not re.search(r"\b(GRANT|REVOKE|ALTER|DROP|CREATE)\s+(?!ROLE\b)", sql, re.I)


def test_role_documentation_uses_atomic_fail_fast_grant_invocations():
    documentation = (ROOT / "docs/database-role-provisioning.md").read_text()
    lines = documentation.splitlines(keepends=True)
    commands = []
    index = 0
    while index < len(lines):
        if not lines[index].lstrip().startswith("psql --single-transaction "):
            index += 1
            continue
        command_lines = [lines[index]]
        while command_lines[-1].endswith("\\\n"):
            index += 1
            command_lines.append(lines[index])
        commands.append("".join(command_lines))
        index += 1

    grant_commands = [command for command in commands if "postgres-grant-" in command]
    assert len(grant_commands) == 6
    for command in grant_commands:
        for continued_line in command.splitlines(keepends=True)[:-1]:
            assert re.search(r"(?<!\\)\\\n$", continued_line), repr(continued_line)

    for script in (
        "postgres-create-roles.sql", "postgres-grant-runtime.sql", "postgres-grant-api.sql",
        "postgres-grant-provisioning.sql", "postgres-grant-credential-issuer.sql",
        "postgres-grant-policy-admin.sql", "postgres-grant-risk-admin.sql",
    ):
        command = next(command for command in commands if f"-f scripts/{script}" in command)
        assert "--single-transaction" in command
        assert "ON_ERROR_STOP=1" in command
    local_bootstrap = documentation.split("### `make run` local bootstrap", 1)[1]
    for script in (
        "postgres-grant-runtime.sql", "postgres-grant-api.sql", "postgres-grant-provisioning.sql",
        "postgres-grant-credential-issuer.sql", "postgres-grant-policy-admin.sql",
        "postgres-grant-risk-admin.sql",
    ):
        assert script in local_bootstrap


def test_all_application_grant_scripts_normalize_legacy_acl_surfaces_first():
    scripts = {
        "sentinelx_api": "postgres-grant-api.sql",
        "sentinelx_runtime": "postgres-grant-runtime.sql",
        "sentinelx_credential_issuer": "postgres-grant-credential-issuer.sql",
        "sentinelx_policy_admin": "postgres-grant-policy-admin.sql",
        "sentinelx_risk_admin": "postgres-grant-risk-admin.sql",
        "sentinelx_provisioner": "postgres-grant-provisioning.sql",
    }
    normalizer = (ROOT / "scripts/postgres-normalize-application-acls.sql").read_text()
    legacy_acls = {
        "table": {"DELETE", "TRUNCATE", "UPDATE"},
        "column": {"SELECT", "UPDATE"},
        "sequence": {"USAGE", "SELECT", "UPDATE"},
        "routine": {"EXECUTE"},
        "public": {"SELECT", "USAGE", "EXECUTE", "CREATE", "TEMP"},
        "default_table": {"SELECT", "INSERT", "UPDATE"},
        "default_sequence": {"USAGE", "SELECT", "UPDATE"},
        "default_routine": {"EXECUTE"},
    }
    # Static legacy-ACL simulation inputs must remain covered by an explicit
    # category-wide REVOKE; this is not live PostgreSQL privilege proof.
    assert set(legacy_acls) == {
        "table", "column", "sequence", "routine", "public",
        "default_table", "default_sequence", "default_routine",
    }
    required_normalization = (
        "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES (%s) ON TABLE %s FROM %I",
        "REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES ON ALL PROCEDURES IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES ON SCHEMA public FROM %I",
        "GRANT USAGE ON SCHEMA public TO %I",
        "REVOKE ALL PRIVILEGES ON DATABASE %I FROM %I",
        "GRANT CONNECT ON DATABASE %I TO %I",
        "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %I",
        "REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC",
        "REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC",
        "REVOKE ALL PRIVILEGES ON ALL PROCEDURES IN SCHEMA public FROM PUBLIC",
        "REVOKE ALL PRIVILEGES ON TABLES FROM :\"application_role\", PUBLIC",
        "REVOKE ALL PRIVILEGES ON SEQUENCES FROM :\"application_role\", PUBLIC",
        "REVOKE EXECUTE ON FUNCTIONS FROM :\"application_role\", PUBLIC",
    )
    for marker in required_normalization:
        assert marker in normalizer
    for role, filename in scripts.items():
        sql = (ROOT / "scripts" / filename).read_text()
        assert f"\\set application_role {role}" in sql
        normalizer_position = sql.index("postgres-normalize-application-acls.sql")
        first_grant = sql.find("GRANT ")
        assert first_grant < 0 or normalizer_position < first_grant
        assert sql.index("postgres-assert-migrator-integrity-ownership.sql") < normalizer_position
        assert "postgres-assert-no-application-object-owners.sql" in sql


def test_bootstrap_normalizes_public_creation_paths_and_future_defaults():
    sql = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    roles = (
        "sentinelx_api", "sentinelx_runtime", "sentinelx_provisioner",
        "sentinelx_credential_issuer", "sentinelx_policy_admin", "sentinelx_risk_admin",
    )
    assert "REVOKE CREATE, TEMPORARY ON DATABASE :\"database_name\" FROM PUBLIC" in sql
    assert "REVOKE CREATE ON SCHEMA public FROM PUBLIC" in sql
    assert "postgres-assert-no-application-object-owners.sql" in sql
    for role in roles:
        assert role in sql.split("REVOKE CREATE, TEMPORARY ON DATABASE", 1)[1].split(";", 1)[0]
        assert role in sql.split("REVOKE CREATE ON SCHEMA public", 1)[1].split(";", 1)[0]
        assert role in sql.split("ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator", 1)[1]
    assert "REVOKE EXECUTE ON FUNCTIONS" in sql


def test_application_owner_guard_covers_relations_routines_types_schema_and_database():
    sql = (ROOT / "scripts/postgres-assert-no-application-object-owners.sql").read_text()
    assert "c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f', 'i', 'I')" in sql
    for catalog in ("pg_proc", "pg_type", "pg_namespace", "pg_database"):
        assert catalog in sql
    executable_sql = re.sub(r"--[^\n]*", "", sql)
    assert not re.search(r"\b(GRANT|REVOKE|ALTER|DROP|CREATE)\s+(?!ROLE\b)", executable_sql, re.I)


def test_bootstrap_and_grant_scripts_fail_closed_on_integrity_object_ownership():
    bootstrap = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    app_owner_guard = (ROOT / "scripts/postgres-reject-application-integrity-owners.sql").read_text()
    migrator_guard = (ROOT / "scripts/postgres-assert-migrator-integrity-ownership.sql").read_text()
    grant_paths = (
        "postgres-grant-api.sql", "postgres-grant-runtime.sql",
        "postgres-grant-credential-issuer.sql", "postgres-grant-policy-admin.sql",
        "postgres-grant-risk-admin.sql", "postgres-grant-provisioning.sql",
    )

    assert r"\ir postgres-reject-application-integrity-owners.sql" in bootstrap
    for table in MIGRATOR_OWNED_INTEGRITY_TABLES:
        assert f"'{table}'" in app_owner_guard and f"'{table}'" in migrator_guard
    for sequence in MIGRATOR_OWNED_INTEGRITY_SEQUENCES:
        assert f"'{sequence}'" in app_owner_guard and f"'{sequence}'" in migrator_guard
    for function, relation in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS:
        assert f"'{function}'" in app_owner_guard
        assert f"('{function}', '{relation}')" in migrator_guard

    for path in grant_paths:
        sql = (ROOT / "scripts" / path).read_text()
        assert r"\ir postgres-assert-migrator-integrity-ownership.sql" in sql
    assert "sentinelx_migrator" in migrator_guard
    assert "pg_trigger" in migrator_guard and "tgrelid" in migrator_guard
    assert "tgenabled IN ('O', 'A')" in migrator_guard
    for role in (
        "sentinelx_api", "sentinelx_runtime", "sentinelx_credential_issuer",
        "sentinelx_policy_admin", "sentinelx_risk_admin", "sentinelx_provisioner",
    ):
        assert role in app_owner_guard


def test_preflight_and_verifier_trigger_inventories_match_migrations():
    preflight = (ROOT / "scripts/postgres-assert-migrator-integrity-ownership.sql").read_text()
    verifier = (ROOT / "scripts/postgres-check-role-security.sql").read_text()

    def pairs(sql, marker, end_marker):
        block = sql.split(marker, 1)[1].split(end_marker, 1)[0]
        return re.findall(r"\('([^']+)', '([^']+)'\)", block)

    preflight_pairs = pairs(preflight, "SELECT * FROM (VALUES", ") AS protected(function_name, relation_name)")
    verifier_pairs = pairs(verifier, "WITH protected(function_name, relation_name) AS (", "\n)\nSELECT")
    assert preflight_pairs
    assert "voice_events" in MIGRATOR_OWNED_INTEGRITY_TABLES
    assert "voice_events_id_seq" in MIGRATOR_OWNED_INTEGRITY_SEQUENCES
    assert ("sentinelx_reject_voice_event_mutation", "voice_events") in preflight_pairs
    assert len(preflight_pairs) == len(set(preflight_pairs))
    assert set(preflight_pairs) == set(verifier_pairs)
    assert set(preflight_pairs) == set(MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS)
    transition = (ROOT / "scripts/postgres-transition-ownership.sql").read_text()
    app_guard = (ROOT / "scripts/postgres-reject-application-integrity-owners.sql").read_text()
    for sql in (transition, app_guard):
        function_arrays = sql.split("FOREACH object_name IN ARRAY ARRAY[")
        assert len(function_arrays) >= 3
        function_names = re.findall(r"'([^']+)'", function_arrays[-1].split("] LOOP", 1)[0])
        assert set(function_names) == {name for name, _ in preflight_pairs}
    assert "owner_is_migrator" in verifier
    assert "enabled_on_expected_relation" in verifier
    migrations = "\n".join(
        path.read_text() for path in (ROOT / "migrations/alembic/versions").glob("*.py")
    )
    generated_functions = {
        "guard_operator_identities_no_delete": ("_create_immutable_identity_trigger(", '"guard_operator_identities"'),
        "guard_tenant_operator_memberships_no_delete": (
            "_create_immutable_identity_trigger(", '"guard_tenant_operator_memberships"',
        ),
        "guard_tenant_operator_role_grants": ("_create_no_delete_trigger(", '"guard_tenant_operator_role_grants"'),
        "guard_incident_service_identities_no_delete": (
            "_create_immutable_identity_trigger(", '"guard_incident_service_identities"',
        ),
        "guard_tenant_incident_service_grants": (
            "_create_no_delete_trigger(", '"guard_tenant_incident_service_grants"',
        ),
        "guard_incidents_no_delete": ('for table in ("incidents", "incident_case_links")', 'f"guard_{table}_no_delete"'),
        "guard_incident_case_links_no_delete": (
            'for table in ("incidents", "incident_case_links")', 'f"guard_{table}_no_delete"',
        ),
        "guard_incident_events_append_only": ('_append_only("incident_events")', 'f"guard_{table}_append_only"'),
    }
    for name in {name for name, _ in preflight_pairs}:
        if f"CREATE FUNCTION {name}()" not in migrations:
            assert name in migrations or all(part in migrations for part in generated_functions[name])
    assert ("guard_operator_access_events", "operator_access_events") in preflight_pairs
    assert ("guard_tenant_incident_service_grants", "tenant_incident_service_grants") in preflight_pairs
    assert ("guard_operator_access_events_no_delete", "operator_access_events") not in preflight_pairs
    assert ("guard_tenant_incident_service_grants_no_delete", "tenant_incident_service_grants") not in preflight_pairs


def test_psql_bootstrap_and_grant_scripts_stop_on_sql_errors_before_mutations():
    bootstrap = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    membership_guard = (ROOT / "scripts/postgres-assert-no-application-role-memberships.sql").read_text()
    ownership_guard = (ROOT / "scripts/postgres-assert-migrator-integrity-ownership.sql").read_text()
    application_owner_guard = (ROOT / "scripts/postgres-reject-application-integrity-owners.sql").read_text()
    grant_scripts = (
        "postgres-grant-api.sql", "postgres-grant-runtime.sql",
        "postgres-grant-credential-issuer.sql", "postgres-grant-policy-admin.sql",
        "postgres-grant-risk-admin.sql", "postgres-grant-provisioning.sql",
    )

    for script in (membership_guard, ownership_guard, application_owner_guard):
        assert script.lstrip().startswith("--")
        assert "\\set ON_ERROR_STOP on" in script

    # The guard fragments enable ON_ERROR_STOP themselves, and bootstrap runs
    # both before its first role creation or privilege change.
    assert bootstrap.index("\\set ON_ERROR_STOP on") < bootstrap.index("DO $$")
    assert bootstrap.index("\\ir postgres-assert-no-application-role-memberships.sql") < bootstrap.index("DO $$")
    assert bootstrap.index("\\ir postgres-reject-application-integrity-owners.sql") < bootstrap.index("DO $$")
    assert bootstrap.index("\\ir postgres-reject-application-integrity-owners.sql") < bootstrap.index("REVOKE CREATE")

    for name in grant_scripts:
        script = (ROOT / "scripts" / name).read_text()
        assert "\\set ON_ERROR_STOP on" in script
        assert script.index("\\set ON_ERROR_STOP on") < script.index("\\ir postgres-assert-no-application-role-memberships.sql")
        assert script.index("\\ir postgres-assert-no-application-role-memberships.sql") < script.index(
            "\\ir postgres-assert-migrator-integrity-ownership.sql"
        )
        mutation_markers = [
            index for marker in ("GRANT ", "REVOKE ")
            if (index := script.find(marker)) >= 0
        ]
        assert mutation_markers
        assert script.index("\\ir postgres-assert-migrator-integrity-ownership.sql") < min(mutation_markers)

    # Direct invocation of each include is safe too: each fragment enables
    # psql error-stop before its first DO block can fail.
    for script in (membership_guard, ownership_guard, application_owner_guard):
        assert script.index("\\set ON_ERROR_STOP on") < script.index("DO $$")


def test_application_membership_guard_checks_transitive_paths_and_ignores_noinherit():
    guard = (ROOT / "scripts/postgres-assert-no-application-role-memberships.sql").read_text()
    verifier = (ROOT / "scripts/postgres-check-role-security.sql").read_text()
    assert "WITH RECURSIVE membership_component" in guard
    assert "JOIN pg_auth_members" in guard
    assert "membership.member = membership_component.role_oid" in guard
    assert "membership.roleid = membership_component.role_oid" in guard
    assert "NOINHERIT does not prohibit SET ROLE" in guard
    assert "Application-role membership paths" in verifier
    assert "has_unauthorized_membership_path" in verifier
    assert "WITH RECURSIVE application_membership_paths" in verifier
    for role in (
        "sentinelx_api", "sentinelx_runtime", "sentinelx_credential_issuer",
        "sentinelx_policy_admin", "sentinelx_risk_admin", "sentinelx_provisioner",
    ):
        assert role in guard
        assert role in verifier


def test_runtime_grant_script_removes_legacy_finding_case_delete_and_preserves_dml():
    sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    parsed = _parse_acl_statements(sql)
    legacy_acl = {
        ("SELECT", "public.finding_cases"),
        ("INSERT", "public.finding_cases"),
        ("UPDATE", "public.finding_cases"),
        ("DELETE", "public.finding_cases"),
    }

    # Model the explicit GRANT/REVOKE statements in order against a legacy ACL.
    # This checks script transition intent; it does not execute PostgreSQL SQL.
    for _run in range(2):
        for acl in parsed:
            if (
                acl.object_type == "TABLE"
                and acl.object_name == "public.finding_cases"
                and acl.grantee == "sentinelx_runtime"
            ):
                key = (acl.privilege, acl.object_name)
                if acl.action == "GRANT":
                    legacy_acl.add(key)
                elif acl.action == "REVOKE":
                    legacy_acl.discard(key)

    assert legacy_acl == {
        ("SELECT", "public.finding_cases"),
        ("INSERT", "public.finding_cases"),
        ("UPDATE", "public.finding_cases"),
    }
    guard = sql.index("current_database() = :'database_name'")
    revoke = sql.index("REVOKE DELETE ON TABLE public.finding_cases")
    assert guard < revoke


def test_administrative_grant_scripts_are_guarded_and_minimal():
    specs = {
        "credential-issuer": {
            "role": "sentinelx_credential_issuer",
            "grants": {
                "SELECT, INSERT": {"producer_credentials"},
                "INSERT": set(),
            },
            "sequence": set(),
            "expected": {
                ("SELECT", "TABLE", "public.producer_credentials", ()),
                ("INSERT", "TABLE", "public.producer_credentials", ()),
                ("UPDATE", "TABLE", "public.producer_credentials", ("revoked_at",)),
            },
        },
        "policy-admin": {
            "role": "sentinelx_policy_admin",
            "grants": {
                "SELECT, INSERT": {"policy_identities", "policy_versions"},
                "INSERT": set(),
            },
            "sequence": set(),
            "expected": {
                ("SELECT", "TABLE", "public.policy_identities", ()),
                ("INSERT", "TABLE", "public.policy_identities", ()),
                ("SELECT", "TABLE", "public.policy_versions", ()),
                ("INSERT", "TABLE", "public.policy_versions", ()),
                ("UPDATE", "TABLE", "public.policy_versions",
                 ("status", "approved_by", "approved_at", "approval_reference", "effective_at", "updated_at")),
            },
        },
        "risk-admin": {
            "role": "sentinelx_risk_admin",
            "grants": {
                "SELECT, INSERT": {"risk_model_versions", "risk_model_approval_events"},
                "INSERT": set(),
            },
            "sequence": {"risk_model_approval_events_id_seq"},
            "expected": {
                ("SELECT", "TABLE", "public.risk_model_versions", ()),
                ("INSERT", "TABLE", "public.risk_model_versions", ()),
                ("SELECT", "TABLE", "public.risk_model_approval_events", ()),
                ("INSERT", "TABLE", "public.risk_model_approval_events", ()),
                ("USAGE", "SEQUENCE", "public.risk_model_approval_events_id_seq", ()),
            },
        },
    }
    for suffix, spec in specs.items():
        sql = (ROOT / f"scripts/postgres-grant-{suffix}.sql").read_text()
        assert "\\if :{?database_name}" in sql
        assert "current_database() = :'database_name'" in sql
        assert "connected database does not match database_name" in sql
        role = spec["role"]
        _assert_admin_script_acl(sql, role, spec["expected"])
        _assert_no_admin_dangerous_privileges(sql, role)
        for privilege, expected_tables in spec["grants"].items():
            assert _grants(sql, privilege, role) == expected_tables
        assert _sequence_grants(sql, role) == spec["sequence"]
        assert not re.search(rf"GRANT\s+[^;]*\b(ALL|DELETE|TRUNCATE|REFERENCES|TRIGGER)\b[^;]*TO {role}", sql, re.I)
        assert "PASSWORD" not in sql

    policy_sql = (ROOT / "scripts/postgres-grant-policy-admin.sql").read_text()
    assert "REVOKE UPDATE ON TABLE public.policy_versions FROM sentinelx_policy_admin;" in policy_sql
    assert "REVOKE UPDATE (status, approved_by, approved_at, approval_reference, effective_at, updated_at)" in policy_sql
    assert "GRANT UPDATE (status, approved_by, approved_at, approval_reference, effective_at, updated_at)" in policy_sql
    assert not re.search(r"GRANT\s+UPDATE\s+ON\s+TABLE\s+public\.policy_versions", policy_sql, re.I)

    credential_sql = (ROOT / "scripts/postgres-grant-credential-issuer.sql").read_text()
    credential_acls = _parse_acl_statements(credential_sql)
    credential_grants = [
        acl for acl in credential_acls
        if acl.action == "GRANT" and acl.grantee == "sentinelx_credential_issuer"
        and acl.object_name == "public.producer_credentials"
    ]
    assert {(acl.privilege, acl.columns) for acl in credential_grants} == {
        ("SELECT", ()), ("INSERT", ()), ("UPDATE", ("revoked_at",)),
    }
    assert not any(
        acl.privilege in {"UPDATE", "DELETE", "ALL"} and not acl.columns
        for acl in credential_grants
    )
    assert "\\ir postgres-normalize-application-acls.sql" in credential_sql


def test_acl_parser_covers_combined_column_public_default_and_unexpected_role_grants():
    fixture_sql = """
    GRANT SELECT, UPDATE (revoked_at, name) ON TABLE public.producer_credentials
      TO sentinelx_runtime, unexpected_role;
    GRANT USAGE ON SEQUENCE public.risk_model_approval_events_id_seq TO PUBLIC;
    ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public
      GRANT INSERT, UPDATE ON TABLES TO sentinelx_runtime;
    REVOKE INSERT, UPDATE ON TABLE public.policy_versions FROM sentinelx_runtime;
    GRANT CREATE ON SCHEMA public TO sentinelx_policy_admin;
    """
    parsed = _parse_acl_statements(fixture_sql)
    assert {
        (acl.action, acl.privilege, acl.object_type, acl.object_name, acl.grantee, acl.columns)
        for acl in parsed
    } == {
        ("GRANT", "SELECT", "TABLE", "public.producer_credentials", "sentinelx_runtime", ()),
        ("GRANT", "SELECT", "TABLE", "public.producer_credentials", "unexpected_role", ()),
        ("GRANT", "UPDATE", "TABLE", "public.producer_credentials", "sentinelx_runtime", ("revoked_at", "name")),
        ("GRANT", "UPDATE", "TABLE", "public.producer_credentials", "unexpected_role", ("revoked_at", "name")),
        ("GRANT", "USAGE", "SEQUENCE", "public.risk_model_approval_events_id_seq", "public", ()),
        ("GRANT", "INSERT", "DEFAULT TABLES", "*", "sentinelx_runtime", ()),
        ("GRANT", "UPDATE", "DEFAULT TABLES", "*", "sentinelx_runtime", ()),
        ("REVOKE", "INSERT", "TABLE", "public.policy_versions", "sentinelx_runtime", ()),
        ("REVOKE", "UPDATE", "TABLE", "public.policy_versions", "sentinelx_runtime", ()),
        ("GRANT", "CREATE", "SCHEMA", "public", "sentinelx_policy_admin", ()),
    }


@pytest.mark.parametrize("unexpected", [
    "GRANT INSERT, UPDATE, DELETE ON TABLE public.producer_credentials TO sentinelx_runtime;",
    "GRANT UPDATE (revoked_at) ON TABLE public.producer_credentials TO sentinelx_runtime;",
    "GRANT INSERT ON TABLE public.policy_versions TO PUBLIC;",
    "ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public GRANT UPDATE ON TABLES TO sentinelx_runtime;",
])
def test_runtime_restriction_detects_unexpected_fixture_grants(unexpected):
    runtime_sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    assert _runtime_admin_write_violations(runtime_sql + "\n" + unexpected)


@pytest.mark.parametrize("unexpected", [
    "GRANT DELETE ON TABLE public.risk_model_versions TO sentinelx_risk_admin;",
    "GRANT TRUNCATE, REFERENCES, TRIGGER ON TABLE public.risk_model_versions TO sentinelx_risk_admin;",
    "GRANT CREATE ON SCHEMA public TO sentinelx_risk_admin;",
    "GRANT SELECT ON TABLE public.incidents TO unexpected_role;",
    "GRANT SELECT ON TABLE public.incidents TO PUBLIC;",
])
def test_admin_grant_policy_detects_unexpected_fixture_grants(unexpected):
    script = (ROOT / "scripts/postgres-grant-risk-admin.sql").read_text()
    role = "sentinelx_risk_admin"
    expected = {
        ("SELECT", "TABLE", "public.risk_model_versions", ()),
        ("INSERT", "TABLE", "public.risk_model_versions", ()),
        ("SELECT", "TABLE", "public.risk_model_approval_events", ()),
        ("INSERT", "TABLE", "public.risk_model_approval_events", ()),
        ("USAGE", "SEQUENCE", "public.risk_model_approval_events_id_seq", ()),
    }
    with pytest.raises(AssertionError):
        _assert_admin_script_acl(script + "\n" + unexpected, role, expected)


def test_runtime_table_grants_match_worker_and_replay_operations():
    # Independent of the SQL manifest, so widening both files still fails.
    sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    inserted = {
        "processing_receipts", "evaluation_runs", "consumer_dead_letters",
        "conversation_evaluation_replays", "conversation_evaluation_replay_facts",
        "finding_cases", "finding_occurrences", "finding_case_events",
        "finding_generation_jobs", "risk_score_snapshots", "risk_generation_jobs",
    }
    selected = inserted | {
        "voice_events", "conversations", "structured_facts", "producer_credentials",
        "outbox_records", "policy_versions", "risk_model_versions", "risk_model_approval_events",
    }
    updated = {
        "outbox_records", "processing_receipts", "consumer_dead_letters",
        "finding_cases", "finding_generation_jobs", "risk_generation_jobs",
    }
    actual = {
        (acl.privilege, acl.object_name, acl.columns)
        for acl in _parse_acl_statements(sql)
        if acl.action == "GRANT" and acl.object_type == "TABLE"
    }
    assert actual == {
        *(("SELECT", f"public.{table}", ()) for table in selected),
        *(("INSERT", f"public.{table}", ()) for table in inserted),
        *(("UPDATE", f"public.{table}", ()) for table in updated),
        ("UPDATE", "public.conversations", ("updated_at",)),
    }


def test_explicit_runtime_sequences_map_to_integer_primary_keys():
    sql = (ROOT / "scripts/postgres-grant-runtime.sql").read_text()
    sequences = _sequence_grants(sql, "sentinelx_runtime")
    assert sequences == {
        "processing_receipts_id_seq", "evaluation_runs_id_seq", "consumer_dead_letters_id_seq",
        "finding_cases_id_seq", "finding_case_events_id_seq", "finding_generation_jobs_id_seq",
        "risk_score_snapshots_id_seq", "risk_generation_jobs_id_seq",
    }
    assert all(
        acl.privilege == "USAGE" for acl in _parse_acl_statements(sql)
        if acl.action == "GRANT" and acl.object_type == "SEQUENCE"
    )
    for sequence in sequences:
        table_name = sequence.removesuffix("_id_seq")
        assert table_name in Base.metadata.tables
        primary_key = Base.metadata.tables[table_name].c.get("id")
        assert primary_key is not None and primary_key.primary_key
        assert isinstance(primary_key.type, Integer)


def test_ownership_transition_is_fixed_allowlist_not_database_wide():
    sql = (ROOT / "scripts/postgres-transition-ownership.sql").read_text()
    assert "current_database() = :'database_name'" in sql
    assert "ALTER TABLE %I.%I OWNER TO %I" in sql
    assert "ALTER SEQUENCE %I.%I OWNER TO %I" in sql
    assert "ALTER FUNCTION %I.%I() OWNER TO %I" in sql
    assert "'guard_operator_access_events_no_update'" in sql
    assert "REASSIGN OWNED" not in sql
    assert "ALTER SCHEMA" not in sql
    assert "SUPERUSER" not in sql and "BYPASSRLS" not in sql
    for table_name in Base.metadata.tables:
        assert f"'{table_name}'" in sql


def test_provisioning_grants_reference_migration_defined_objects_only():
    sql = (ROOT / "scripts/postgres-grant-provisioning.sql").read_text()
    migration_sql = "\n".join(
        path.read_text()
        for path in (ROOT / "migrations/alembic/versions").glob("*.py")
    )
    for table_name in (
        "operator_identities", "tenant_operator_memberships",
        "tenant_operator_role_grants", "operator_access_events",
    ):
        assert re.search(rf'op\.create_table\(\s*"{table_name}"', migration_sql)
    assert "GRANT SELECT, INSERT ON TABLE public.operator_identities" in sql
    assert "GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_operator_memberships" in sql
    assert "GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_operator_role_grants" in sql
    assert "GRANT INSERT ON TABLE public.operator_access_events" in sql
    assert "GRANT UPDATE ON TABLE public.operator_identities" not in sql
    assert "GRANT SELECT ON TABLE public.operator_access_events" not in sql
    assert _grants(sql, "SELECT, INSERT", "sentinelx_provisioner") == {"operator_identities"}
    assert _grants(sql, "SELECT, INSERT, UPDATE", "sentinelx_provisioner") == {
        "tenant_operator_memberships", "tenant_operator_role_grants",
    }
    assert _grants(sql, "INSERT", "sentinelx_provisioner") == {"operator_access_events"}
    assert "GRANT USAGE, SELECT ON SEQUENCE" not in sql
    assert "GRANT DELETE" not in sql
    for sequence in _sequence_grants(sql, "sentinelx_provisioner"):
        assert f"{sequence.removesuffix('_id_seq')}" in migration_sql
        assert 'Column("id", sa.Integer(), primary_key=True, autoincrement=True)' in migration_sql


def test_operator_access_event_insert_does_not_use_implicit_returning():
    table = Base.metadata.tables["operator_access_events"]
    assert table.implicit_returning is False


def test_compose_keeps_provisioning_and_migration_urls_out_of_api_and_workers():
    import yaml

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    for name in ("api", "outbox-publisher", "event-consumer", "finding-projector", "risk-projector"):
        environment = compose["services"][name].get("environment", {})
        assert "DATABASE_URL" in environment
        assert "MIGRATION_DATABASE_URL" not in environment
        assert "OPERATOR_PROVISIONING_DATABASE_URL" not in environment


def test_effective_acl_manifest_matches_all_explicit_grants():
    """Keep postconditions aligned with grants, including column and sequence ACLs."""
    scripts = {
        "sentinelx_api": "api",
        "sentinelx_runtime": "runtime",
        "sentinelx_credential_issuer": "credential-issuer",
        "sentinelx_policy_admin": "policy-admin",
        "sentinelx_risk_admin": "risk-admin",
        "sentinelx_provisioner": "provisioning",
    }
    expected = set()
    for role, name in scripts.items():
        sql = (ROOT / f"scripts/postgres-grant-{name}.sql").read_text()
        for acl in _parse_acl_statements(sql):
            if acl.action != "GRANT" or acl.grantee != role:
                continue
            assert acl.object_type in {"TABLE", "SEQUENCE"}
            assert acl.object_name.startswith("public.")
            for column in acl.columns or ("",):
                expected.add((role, acl.object_type.lower(), acl.object_name[7:], acl.privilege, column))
        assert "\\ir postgres-assert-application-acls.sql" in sql
        assert sql.index("postgres-assert-application-acls.sql") > sql.rindex("GRANT ")
        assert "SAVEPOINT sentinelx_acl_atomic;" in sql
        assert "RELEASE SAVEPOINT sentinelx_acl_atomic;" in sql
    manifest = (ROOT / "scripts/postgres-expected-application-acls.sql").read_text()
    entries = re.findall(r"\('(\w+)', '(\w+)', '(\w+)', '(\w+)', '(\w*)'\)", manifest)
    assert len(entries) == len(set(entries))
    assert set(entries) == expected


def test_acl_postconditions_cover_effective_privileges_and_scope():
    assertion = (ROOT / "scripts/postgres-assert-application-acls.sql").read_text()
    scope = (ROOT / "scripts/postgres-assert-supported-acl-scope.sql").read_text()
    creator_checks = (ROOT / "scripts/postgres-assert-supported-creator-acls.sql").read_text()
    normalizer = (ROOT / "scripts/postgres-normalize-application-acls.sql").read_text()
    verifier = (ROOT / "scripts/postgres-check-role-security.sql").read_text()
    for function in (
        "has_table_privilege", "has_column_privilege", "has_sequence_privilege",
        "has_function_privilege", "has_schema_privilege", "has_database_privilege",
    ):
        assert function in assertion
    assert "WITH GRANT OPTION" in assertion
    assert "unexpected PUBLIC object privileges" in assertion
    assert "pg_default_acl" in assertion
    assert "acldefault(kinds.acl_kind, r.oid)" in assertion
    assert "('S'::\"char\", 's'::\"char\")" in assertion
    assert "unsupported public relation" in scope
    assert "unexpected public schema creator" in creator_checks
    assert "additional user schemas" in scope
    assert normalizer.index("postgres-assert-supported-acl-scope.sql") < normalizer.index("REVOKE ALL PRIVILEGES ON ALL TABLES")
    assert "missing expected ACL target" in assertion
    assert "sentinelx_allow_legacy_owner_defaults" not in normalizer + creator_checks
    assert "WHEN c.relkind = 'S' THEN 's'::\"char\"" in verifier


def test_bootstrap_runs_scope_only_guard_before_any_mutation():
    bootstrap = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    scope = (ROOT / "scripts/postgres-assert-supported-acl-scope.sql").read_text()
    creator_checks = (ROOT / "scripts/postgres-assert-supported-creator-acls.sql").read_text()
    ownership = (ROOT / "scripts/postgres-assert-supported-ownership.sql").read_text()
    assert "relowner" not in scope and "proowner" not in scope
    assert "pg_default_acl" not in scope and "has_schema_privilege" not in scope
    assert "ALTER" not in re.sub(r"--[^\n]*", "", scope)
    scope_position = bootstrap.index("postgres-assert-supported-acl-scope.sql")
    first_mutation = min(
        position for marker in ("CREATE ROLE", "REVOKE CREATE", "ALTER DEFAULT PRIVILEGES", "GRANT CONNECT")
        if (position := bootstrap.find(marker)) >= 0
    )
    assert "sentinelx_allow_legacy_owner_defaults" not in bootstrap
    assert ownership.count("FOREACH object_name IN ARRAY ARRAY[") == 2
    assert scope_position < first_mutation
    assert bootstrap.index("postgres-assert-supported-creator-acls.sql") < first_mutation
    assert bootstrap.index("postgres-assert-supported-ownership.sql") < first_mutation
    assert "acl.privilege_type = 'EXECUTE'" in creator_checks
    assert "NOT acl.is_grantable" in creator_checks
    assert "must be owned by sentinelx_migrator" in ownership
    assert "ALTER" not in re.sub(r"--[^\n]*", "", ownership)
    normalizer = (ROOT / "scripts/postgres-normalize-application-acls.sql").read_text()
    assert normalizer.index("postgres-assert-supported-acl-scope.sql") < normalizer.index(
        "postgres-assert-supported-ownership.sql"
    ) < normalizer.index("postgres-assert-supported-creator-acls.sql") < normalizer.index(
        "REVOKE ALL PRIVILEGES ON ALL TABLES"
    )


def test_creator_type_exception_requires_implicit_source_and_excludes_grant_options():
    sql = (ROOT / "scripts/postgres-assert-supported-creator-acls.sql").read_text()
    sql = " ".join(re.sub(r"--[^\n]*", "", sql).split())
    assert (
        "LEFT JOIN pg_default_acl global_acl ON global_acl.defaclrole = creator.oid "
        "AND global_acl.defaclnamespace = 0 AND global_acl.defaclobjtype = kinds.default_kind"
    ) in sql
    assert (
        "COALESCE( global_acl.defaclacl, acldefault(kinds.acl_kind, creator.oid) "
        ")) AS acl_item, global_acl.oid IS NULL AS is_implicit "
        "UNION ALL SELECT unnest(d.defaclacl), false"
    ) in sql
    # PostgreSQL disallows granting WITH GRANT OPTION to PUBLIC. Check that
    # even a grantable entry cannot match either branch of the exception.
    assert (
        "acl.grantee IN (SELECT oid FROM pg_roles WHERE rolname = ANY(app_roles)) "
        "OR (acl.grantee = 0 AND NOT ( NOT acl.is_grantable AND ( "
        "(kinds.default_kind = 'f' AND acl.privilege_type = 'EXECUTE') "
        "OR (kinds.default_kind = 'T' AND defaults.is_implicit "
        "AND acl.privilege_type = 'USAGE') ) ))"
    ) in sql
    postcondition = (ROOT / "scripts/postgres-assert-application-acls.sql").read_text()
    assert """('T'::"char", 'T'::"char")""" in postcondition
    assert "AND (acl.grantee = 0 OR acl.grantee IN (" in postcondition
    assert "is_implicit" not in postcondition


def test_scope_and_creator_supported_object_inventories_match():
    scope = (ROOT / "scripts/postgres-assert-supported-acl-scope.sql").read_text()
    creator = (ROOT / "scripts/postgres-assert-supported-creator-acls.sql").read_text()

    inventories = (
        ("allowed_tables", "supported_relations text[] := ARRAY["),
        ("allowed_sequences", "supported_sequences text[] := ARRAY["),
        ("allowed_functions", "supported_routines text[] := ARRAY["),
    )
    for index, (scope_name, creator_marker) in enumerate(inventories):
        scope_match = re.search(
            rf"{scope_name} text\[\] := ARRAY\[(.*?)\]::text\[\]", scope, re.S
        )
        creator_match = re.search(re.escape(creator_marker) + r"(.*?)\];", creator, re.S)
        assert scope_match is not None and creator_match is not None
        scope_values = set(re.findall(r"'([^']+)'", scope_match.group(1)))
        creator_values = set(re.findall(r"'([^']+)'", creator_match.group(1)))
        assert scope_values == creator_values
        assert len(scope_values) == len(re.findall(r"'([^']+)'", scope_match.group(1))) > 0
        assert len(creator_values) == len(re.findall(r"'([^']+)'", creator_match.group(1)))
        transition = (ROOT / "scripts/postgres-transition-ownership.sql").read_text()
        blocks = re.findall(r"FOREACH object_name IN ARRAY ARRAY\[(.*?)\] LOOP", transition, re.S)
        assert len(blocks) == 3
        assert scope_values == set(re.findall(r"'([^']+)'", blocks[index]))
