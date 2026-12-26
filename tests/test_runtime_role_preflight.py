"""Unit coverage for the startup runtime-role ownership preflight."""

import pytest
from fastapi import HTTPException

from src.operators.access import (
    MIGRATOR_OWNED_INTEGRITY_SEQUENCES,
    MIGRATOR_OWNED_INTEGRITY_TABLES,
    MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS,
    RUNTIME_PROTECTED_TABLES,
    UnsafeIntegrityObjectOwnership,
    UnsafeRuntimeDatabaseRole,
    require_migrator_owned_integrity_tables,
    require_safe_runtime_role,
)
from src.operators import dependencies


class _RoleResult:
    def __init__(self, row):
        self.row = row

    def mappings(self):
        return self

    def one_or_none(self):
        return self.row


class _PreflightDB:
    def __init__(self, *, role=None, owners=None, owned_relations=None):
        defaults = {
            "rolcanlogin": True, "rolsuper": False, "rolbypassrls": False,
            "rolcreatedb": False, "rolcreaterole": False,
            "rolinherit": False, "rolreplication": False, "schema_create": False,
            "database_create": False, "database_temp": False, "has_memberships": False,
        }
        self.role = defaults | (role or {}) if role is not None else None
        self.owners = owners or {}
        self.owned_relations = owned_relations or []
        self.lookups = []

    def execute(self, statement, _parameters=None):
        sql = str(statement)
        if "JOIN pg_namespace n" in sql:
            return _RoleResult(self.owned_relations[0] if self.owned_relations else None)
        return _RoleResult(self.role)

    def scalar(self, statement, parameters):
        assert "to_regclass(:table_name)" in str(statement)
        table_name = parameters["table_name"]
        self.lookups.append(table_name)
        return self.owners.get(table_name.split(".", 1)[-1])


def test_protected_table_inventory_includes_authorization_and_session_tables():
    assert set(RUNTIME_PROTECTED_TABLES) == {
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
    }


@pytest.mark.parametrize("table", RUNTIME_PROTECTED_TABLES)
def test_preflight_rejects_runtime_ownership_of_each_protected_table(table):
    owners = {name: "sentinelx_migrator" for name in RUNTIME_PROTECTED_TABLES}
    owners[table] = "sentinelx_runtime"
    db = _PreflightDB(
        role={"rolname": "sentinelx_runtime", "rolsuper": False, "rolbypassrls": False},
        owners=owners,
    )

    with pytest.raises(UnsafeRuntimeDatabaseRole, match=f"protected table {table}"):
        require_safe_runtime_role(db, protected_tables=RUNTIME_PROTECTED_TABLES)
    assert db.lookups[-1] == f"public.{table}"


def test_preflight_accepts_protected_tables_owned_by_migrator():
    db = _PreflightDB(
        role={"rolname": "sentinelx_runtime", "rolsuper": False, "rolbypassrls": False},
        owners={table: "sentinelx_migrator" for table in RUNTIME_PROTECTED_TABLES},
    )

    require_safe_runtime_role(db, protected_tables=RUNTIME_PROTECTED_TABLES)
    assert db.lookups == [f"public.{table}" for table in RUNTIME_PROTECTED_TABLES]


@pytest.mark.parametrize(
    ("connected_role", "expected_role", "accepted"),
    [
        ("sentinelx_api", "sentinelx_api", True),
        ("sentinelx_runtime", "sentinelx_runtime", True),
        ("sentinelx_runtime", "sentinelx_api", False),
        ("sentinelx_api", "sentinelx_runtime", False),
    ],
)
def test_preflight_expected_role_is_explicit_for_api_and_workers(
    monkeypatch, connected_role, expected_role, accepted
):
    from src.db import runtime_preflight

    class Database:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, statement, _parameters=None):
            sql = str(statement)
            if "FROM pg_roles r WHERE r.rolname = current_user" in sql:
                return _RoleResult({
                    "rolname": connected_role, "rolcanlogin": True,
                    "rolsuper": False, "rolcreatedb": False, "rolcreaterole": False,
                    "rolinherit": False, "rolreplication": False, "rolbypassrls": False,
                    "schema_create": False, "database_create": False,
                    "database_temp": False, "has_memberships": False,
                })
            if "JOIN pg_namespace n" in sql:
                return _RoleResult(None)
            if "FROM pg_roles" in sql:
                return _RoleResult({
                    "rolname": "sentinelx_migrator", "rolsuper": False,
                    "rolbypassrls": False,
                })
            if "sequence_names" in sql:
                return type("Rows", (), {"mappings": lambda _self: type("MappingRows", (), {
                    "all": lambda _s: [
                        {"name": name, "relkind": "S", "owner": "sentinelx_migrator"}
                        for name in MIGRATOR_OWNED_INTEGRITY_SEQUENCES
                    ]
                })()})()
            if "function_names" in sql:
                return type("Rows", (), {"mappings": lambda _self: type("MappingRows", (), {
                    "all": lambda _s: [
                        {
                            "function_name": function_name,
                            "relation_name": relation_name,
                            "owner": "sentinelx_migrator",
                            "trigger_name": f"trg_{relation_name}_integrity",
                            "attached_to_expected_relation": True,
                        }
                        for function_name, relation_name in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS
                    ]
                })()})()
            return type("Rows", (), {
                "mappings": lambda _self: type("MappingRows", (), {
                    "all": lambda _s: [
                        {"name": table, "relkind": "r", "owner": "sentinelx_migrator"}
                        for table in MIGRATOR_OWNED_INTEGRITY_TABLES
                    ]
                })()
            })()

        def scalar(self, _statement, parameters):
            return "sentinelx_migrator" if parameters["table_name"] in {
                f"public.{table}" for table in RUNTIME_PROTECTED_TABLES
            } else None

    database = Database()
    monkeypatch.setattr(runtime_preflight, "SessionLocal", lambda: database)
    if accepted:
        runtime_preflight.preflight_runtime_database(expected_role=expected_role)
    else:
        with pytest.raises(UnsafeRuntimeDatabaseRole, match="must use role"):
            runtime_preflight.preflight_runtime_database(expected_role=expected_role)


class _IntegrityDB:
    def __init__(self, *, role, rows, sequences=None, trigger_functions=None):
        self.role = role
        self.rows = rows
        self.sequences = sequences if sequences is not None else [
            {"name": name, "relkind": "S", "owner": "sentinelx_migrator"}
            for name in MIGRATOR_OWNED_INTEGRITY_SEQUENCES
        ]
        self.trigger_functions = trigger_functions if trigger_functions is not None else [
            {
                "function_name": function_name,
                "relation_name": relation_name,
                "owner": "sentinelx_migrator",
                "trigger_name": f"trg_{relation_name}_integrity",
                "attached_to_expected_relation": True,
            }
            for function_name, relation_name in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS
        ]
        self.calls = []

    def execute(self, statement, _parameters=None):
        self.calls.append((str(statement), _parameters))
        if "FROM pg_roles" in str(statement):
            return _RoleResult(self.role)
        if "sequence_names" in str(statement):
            rows = self.sequences
        elif "function_names" in str(statement):
            rows = self.trigger_functions
        else:
            rows = self.rows
        return type("Rows", (), {"mappings": lambda _self: type("MappingRows", (), {"all": lambda _s: rows})()})()


def test_integrity_table_ownership_requires_migrator_for_each_history_table():
    rows = [
        {"name": name, "relkind": "r", "owner": "sentinelx_migrator"}
        for name in MIGRATOR_OWNED_INTEGRITY_TABLES
    ]
    db = _IntegrityDB(
        role={"rolname": "sentinelx_migrator", "rolsuper": False, "rolbypassrls": False},
        rows=rows,
    )
    schema = "preflight schema"
    require_migrator_owned_integrity_tables(db, schema=schema)
    ownership_query, parameters = next(call for call in db.calls if "unnest" in call[0])
    assert "CAST(:schema AS text)" in ownership_query
    assert "format('%I.%I'" in ownership_query
    assert parameters["schema"] == schema
    assert any("sequence_names" in query for query, _ in db.calls)
    trigger_query, trigger_parameters = next(
        call for call in db.calls if "function_names" in call[0]
    )
    assert "pg_trigger" in trigger_query and "tgrelid" in trigger_query
    assert "t.tgenabled IN ('O', 'A')" in trigger_query
    assert trigger_parameters["function_names"] == [
        function_name for function_name, _ in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS
    ]


@pytest.mark.parametrize(
    "problem",
    [
        "runtime-owner", "missing", "wrong-kind", "missing-role", "app-sequence-owner",
        "app-function-owner", "admin-function-owner", "missing-trigger-function",
        "function-attached-to-wrong-relation", "disabled-trigger", "replica-only-trigger",
    ],
)
def test_integrity_ownership_fails_closed(problem):
    rows = [
        {"name": name, "relkind": "r", "owner": "sentinelx_migrator"}
        for name in MIGRATOR_OWNED_INTEGRITY_TABLES
    ]
    role = {"rolname": "sentinelx_migrator", "rolsuper": False, "rolbypassrls": False}
    sequences = [
        {"name": name, "relkind": "S", "owner": "sentinelx_migrator"}
        for name in MIGRATOR_OWNED_INTEGRITY_SEQUENCES
    ]
    trigger_functions = [
        {
            "function_name": function_name,
            "relation_name": relation_name,
            "owner": "sentinelx_migrator",
            "trigger_name": f"trg_{relation_name}_integrity",
            "attached_to_expected_relation": True,
        }
        for function_name, relation_name in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS
    ]
    if problem == "runtime-owner":
        rows[0]["owner"] = "sentinelx_runtime"
    elif problem == "missing":
        rows[0].update(relkind=None, owner=None)
    elif problem == "wrong-kind":
        rows[0]["relkind"] = "v"
    elif problem == "app-sequence-owner":
        sequences[0]["owner"] = "sentinelx_api"
    elif problem == "app-function-owner":
        trigger_functions[0]["owner"] = "sentinelx_policy_admin"
    elif problem == "admin-function-owner":
        trigger_functions[0]["owner"] = "sentinelx_admin"
    elif problem == "missing-trigger-function":
        trigger_functions[0].update(owner=None, trigger_name=None, attached_to_expected_relation=False)
    elif problem in {"function-attached-to-wrong-relation", "disabled-trigger", "replica-only-trigger"}:
        trigger_functions[0].update(
            trigger_name=None,
            attached_to_expected_relation=False,
        )
    else:
        if problem == "missing-role":
            role = None
    with pytest.raises(UnsafeIntegrityObjectOwnership):
        require_migrator_owned_integrity_tables(
            _IntegrityDB(role=role, rows=rows, sequences=sequences, trigger_functions=trigger_functions)
        )


def test_unrelated_public_function_is_not_in_integrity_inventory():
    expected_function_names = {
        function_name for function_name, _ in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS
    }
    assert "application_helper_function" not in expected_function_names
    db = _IntegrityDB(
        role={"rolname": "sentinelx_migrator", "rolsuper": False, "rolbypassrls": False},
        rows=[{"name": name, "relkind": "r", "owner": "sentinelx_migrator"}
              for name in MIGRATOR_OWNED_INTEGRITY_TABLES],
        trigger_functions=[
            {
                "function_name": function_name,
                "relation_name": relation_name,
                "owner": "sentinelx_migrator",
                "trigger_name": f"trg_{relation_name}_integrity",
                "attached_to_expected_relation": True,
            }
            for function_name, relation_name in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS
        ],
    )
    require_migrator_owned_integrity_tables(db)
    query, parameters = next(call for call in db.calls if "function_names" in call[0])
    assert "application_helper_function" not in parameters["function_names"]


def test_expected_trigger_function_and_relation_attachment_are_accepted():
    db = _IntegrityDB(
        role={"rolname": "sentinelx_migrator", "rolsuper": False, "rolbypassrls": False},
        rows=[
            {"name": name, "relkind": "r", "owner": "sentinelx_migrator"}
            for name in MIGRATOR_OWNED_INTEGRITY_TABLES
        ],
        trigger_functions=[
            {
                "function_name": "sentinelx_guard_policy_version_update",
                "relation_name": "policy_versions",
                "owner": "sentinelx_migrator",
                "trigger_name": "trg_policy_versions_immutable",
                "attached_to_expected_relation": True,
            }
        ],
    )
    require_migrator_owned_integrity_tables(
        db,
        trigger_functions=(("sentinelx_guard_policy_version_update", "policy_versions"),),
    )


@pytest.mark.parametrize(
    "role",
    [
        None,
        {"rolname": "sentinelx_runtime", "rolsuper": True, "rolbypassrls": False},
        {"rolname": "sentinelx_runtime", "rolsuper": False, "rolbypassrls": True},
    ],
    ids=("missing-role", "superuser", "bypassrls"),
)
def test_preflight_fails_closed_for_unsafe_or_missing_role(role):
    with pytest.raises(UnsafeRuntimeDatabaseRole):
        require_safe_runtime_role(_PreflightDB(role=role), protected_tables=RUNTIME_PROTECTED_TABLES)


@pytest.mark.parametrize(
    "unsafe_field",
    [
        "rolcreatedb", "rolcreaterole", "rolinherit", "rolreplication",
        "has_memberships", "schema_create", "database_create", "database_temp",
    ],
)
def test_preflight_rejects_memberships_and_effective_create_privileges(unsafe_field):
    role = {"rolname": "sentinelx_runtime", unsafe_field: True}
    owners = {table: "sentinelx_migrator" for table in RUNTIME_PROTECTED_TABLES}
    with pytest.raises(UnsafeRuntimeDatabaseRole):
        require_safe_runtime_role(
            _PreflightDB(role=role, owners=owners),
            protected_tables=RUNTIME_PROTECTED_TABLES,
        )


def test_preflight_rejects_ownership_of_unprotected_public_relation():
    owners = {table: "sentinelx_migrator" for table in RUNTIME_PROTECTED_TABLES}
    relation = {"relname": "outbox_records", "relkind": "r"}
    with pytest.raises(UnsafeRuntimeDatabaseRole, match="owns public relation outbox_records"):
        require_safe_runtime_role(
            _PreflightDB(
                role={"rolname": "sentinelx_api"},
                owners=owners,
                owned_relations=[relation],
            ),
            expected_role="sentinelx_api",
            protected_tables=RUNTIME_PROTECTED_TABLES,
        )


def test_preflight_fails_closed_when_a_protected_table_is_missing():
    db = _PreflightDB(
        role={"rolname": "sentinelx_runtime", "rolsuper": False, "rolbypassrls": False},
        owners={table: "sentinelx_migrator" for table in RUNTIME_PROTECTED_TABLES[:-1]},
    )

    with pytest.raises(UnsafeRuntimeDatabaseRole, match="cannot resolve protected table operator_sessions"):
        require_safe_runtime_role(db, protected_tables=RUNTIME_PROTECTED_TABLES)


def test_request_dependency_passes_entire_shared_inventory(monkeypatch):
    expected = object()
    captured = {}

    def resolve(_db, *, principal, tenant_id, required_roles, protected_tables):
        captured["tables"] = protected_tables
        return expected

    monkeypatch.setattr(dependencies, "resolve_operator_context", resolve)
    dependency = dependencies.require_operator_roles("viewer")
    request = type("Request", (), {"state": type("State", (), {})()})()
    import asyncio

    result = asyncio.run(dependency(request, object(), "tenant-a", object()))
    assert result is expected
    assert captured["tables"] == RUNTIME_PROTECTED_TABLES
    assert request.state.operator_context is expected


def test_request_dependency_fails_closed_when_shared_inventory_is_unsafe(monkeypatch):
    def reject(*_args, **_kwargs):
        raise UnsafeRuntimeDatabaseRole("runtime owns protected table")

    monkeypatch.setattr(dependencies, "resolve_operator_context", reject)
    dependency = dependencies.require_operator_roles("viewer")
    import asyncio

    with pytest.raises(HTTPException) as error:
        asyncio.run(dependency(object(), object(), "tenant-a", object()))
    assert error.value.status_code == 503
