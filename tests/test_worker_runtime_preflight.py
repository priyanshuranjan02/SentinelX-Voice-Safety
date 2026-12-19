"""Worker entry points must check the shared runtime database boundary first."""

from threading import Event

import pytest

from src.db import runtime_preflight
from src.operators.access import (
    MIGRATOR_OWNED_INTEGRITY_SEQUENCES,
    MIGRATOR_OWNED_INTEGRITY_TABLES,
    MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS,
    RUNTIME_PROTECTED_TABLES,
    UnsafeIntegrityObjectOwnership,
    UnsafeRuntimeDatabaseRole,
)
from src.workers import event_consumer, finding_projector, outbox_publisher, risk_projector


class _Rows:
    def __init__(self, rows):
        self._rows = rows

    def mappings(self):
        return self

    def one_or_none(self):
        return self._rows[0] if self._rows else None

    def all(self):
        return self._rows


class _PreflightDB:
    def __init__(self, *, unsafe_role=False, incorrect_owner=False, role_name="sentinelx_runtime"):
        self.role = {
            "rolname": role_name,
            "rolcanlogin": True,
            "rolsuper": unsafe_role,
            "rolcreatedb": False,
            "rolcreaterole": False,
            "rolinherit": False,
            "rolreplication": False,
            "rolbypassrls": False,
            "schema_create": False,
            "database_create": False,
            "database_temp": False,
            "has_memberships": False,
        }
        self.incorrect_owner = incorrect_owner

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def execute(self, statement, _parameters=None):
        sql = str(statement)
        if "FROM pg_roles r WHERE r.rolname = current_user" in sql:
            return _Rows([self.role])
        if "JOIN pg_namespace n" in sql:
            return _Rows([])
        if "FROM pg_roles" in sql:
            return _Rows([{
                "rolname": "sentinelx_migrator",
                "rolsuper": False,
                "rolbypassrls": False,
            }])
        owner = "sentinelx_runtime" if self.incorrect_owner else "sentinelx_migrator"
        if "sequence_names" in sql:
            return _Rows([
                {"name": name, "relkind": "S", "owner": owner}
                for name in MIGRATOR_OWNED_INTEGRITY_SEQUENCES
            ])
        if "function_names" in sql:
            return _Rows([
                {
                    "function_name": function_name,
                    "relation_name": relation_name,
                    "owner": owner,
                    "trigger_name": f"trg_{relation_name}_integrity",
                    "attached_to_expected_relation": True,
                }
                for function_name, relation_name in MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS
            ])
        return _Rows([
            {"name": name, "relkind": "r", "owner": owner}
            for name in MIGRATOR_OWNED_INTEGRITY_TABLES
        ])

    def scalar(self, _statement, parameters):
        table_name = parameters["table_name"].split(".", 1)[-1]
        return "sentinelx_migrator" if table_name in RUNTIME_PROTECTED_TABLES else None


@pytest.fixture
def fake_runtime_preflight(monkeypatch):
    monkeypatch.setattr(runtime_preflight.settings, "require_safe_runtime_role", True)
    database = {"instance": _PreflightDB()}
    monkeypatch.setattr(runtime_preflight, "SessionLocal", lambda: database["instance"])
    return database


@pytest.mark.parametrize(
    ("unsafe_role", "incorrect_owner", "error_type"),
    [
        (True, False, UnsafeRuntimeDatabaseRole),
        (False, True, UnsafeIntegrityObjectOwnership),
        (False, False, UnsafeRuntimeDatabaseRole),
    ],
    ids=("unsafe-runtime-role", "incorrect-integrity-owner", "unexpected-role"),
)
def test_shared_preflight_rejects_unsafe_role_wrong_owner_and_unexpected_role(
    fake_runtime_preflight, unsafe_role, incorrect_owner, error_type
):
    fake_runtime_preflight["instance"] = _PreflightDB(
        unsafe_role=unsafe_role,
        incorrect_owner=incorrect_owner,
        role_name="sentinelx_migrator" if not unsafe_role and not incorrect_owner else "sentinelx_runtime",
    )
    with pytest.raises(error_type):
        runtime_preflight.preflight_runtime_database()


def test_shared_preflight_accepts_sentinelx_runtime_and_migrator_ownership(
    fake_runtime_preflight,
):
    runtime_preflight.preflight_runtime_database()


_WORKERS = (outbox_publisher, event_consumer, finding_projector, risk_projector)


def _run_worker_main(worker, *, stopped=False):
    if worker is outbox_publisher:
        stop_event = Event()
        if stopped:
            stop_event.set()
        worker.main(stop_event=stop_event, redis_client=object(), install_signals=False)
    elif worker is event_consumer:
        stop_event = Event()
        if stopped:
            stop_event.set()
        worker.main(stop_event=stop_event, redis_client=object(), install_signals=False)
    else:
        worker.main()


@pytest.mark.parametrize("worker", _WORKERS, ids=lambda worker: worker.__name__.split(".")[-1])
@pytest.mark.parametrize(
    ("unsafe_role", "incorrect_owner", "role_name", "error_type"),
    [
        (True, False, "sentinelx_runtime", UnsafeRuntimeDatabaseRole),
        (False, True, "sentinelx_runtime", UnsafeIntegrityObjectOwnership),
        (False, False, "sentinelx_migrator", UnsafeRuntimeDatabaseRole),
    ],
    ids=("unsafe-role", "incorrect-ownership", "wrong-role"),
)
def test_each_worker_stops_before_work_if_shared_preflight_fails(
    monkeypatch, fake_runtime_preflight, worker, unsafe_role, incorrect_owner, role_name, error_type
):
    fake_runtime_preflight["instance"] = _PreflightDB(
        unsafe_role=unsafe_role, incorrect_owner=incorrect_owner, role_name=role_name
    )
    if worker is outbox_publisher:
        monkeypatch.setattr(worker, "publish_pending_batch", lambda **_kwargs: pytest.fail("claimed work"))
    elif worker is event_consumer:
        monkeypatch.setattr(worker, "ensure_consumer_group", lambda *_args: pytest.fail("consumed work"))
    else:
        monkeypatch.setattr(worker, "run_worker", lambda *_args: pytest.fail("processed jobs"))
    with pytest.raises(error_type):
        _run_worker_main(worker)


@pytest.mark.parametrize("worker", _WORKERS, ids=lambda worker: worker.__name__.split(".")[-1])
def test_each_worker_runs_preflight_before_starting_with_valid_runtime(
    monkeypatch, fake_runtime_preflight, worker
):
    disposed = []
    monkeypatch.setattr(worker, "engine", type("Engine", (), {"dispose": lambda _self: disposed.append(True)})())
    if worker in {outbox_publisher, event_consumer}:
        monkeypatch.setattr(worker, "create_redis_client", lambda: pytest.fail("should use injected client"))
        if worker is outbox_publisher:
            monkeypatch.setattr(worker, "make_redis_client", lambda: pytest.fail("should use injected client"))
        _run_worker_main(worker, stopped=True)
    else:
        monkeypatch.setattr(worker.signal, "signal", lambda *_args: None)
        monkeypatch.setattr(worker, "run_worker", lambda *_args, **_kwargs: None)
        _run_worker_main(worker)
    assert disposed == [True]
