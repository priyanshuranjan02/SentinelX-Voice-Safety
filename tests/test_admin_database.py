from types import SimpleNamespace

import pytest
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from src.core.config import settings
from src.db import admin_sessions


@pytest.mark.parametrize(
    ("factory_name", "setting_name", "role"),
    [
        ("policy_admin_session_factory", "policy_admin_database_url", "sentinelx_policy_admin"),
        ("risk_admin_session_factory", "risk_admin_database_url", "sentinelx_risk_admin"),
    ],
)
def test_admin_session_factory_requires_and_enforces_its_dedicated_url(
    monkeypatch, factory_name, setting_name, role
):
    factory = getattr(admin_sessions, factory_name)
    monkeypatch.setattr(settings, setting_name, None)
    monkeypatch.setattr(
        settings, "database_url", "postgresql+psycopg://sentinelx_runtime@runtime.invalid/db"
    )
    with pytest.raises(admin_sessions.AdministrativeDatabaseConfigurationError, match="required"):
        factory()

    monkeypatch.setattr(
        settings,
        setting_name,
        SecretStr("postgresql+psycopg://sentinelx_runtime@runtime.invalid/db"),
    )
    with pytest.raises(admin_sessions.AdministrativeDatabaseConfigurationError, match=role):
        factory()


@pytest.mark.parametrize(
    ("factory_name", "setting_name", "role"),
    [
        ("policy_admin_session_factory", "policy_admin_database_url", "sentinelx_policy_admin"),
        ("risk_admin_session_factory", "risk_admin_database_url", "sentinelx_risk_admin"),
    ],
)
def test_admin_session_factory_builds_only_the_expected_postgres_engine(
    monkeypatch, factory_name, setting_name, role
):
    observed = []
    engine = SimpleNamespace(dispose=lambda: None)
    monkeypatch.setattr(
        settings,
        setting_name,
        SecretStr(f"postgresql+psycopg://{role}:hidden@admin.invalid/sentinelx"),
    )

    def create_engine(url, **kwargs):
        observed.append((make_url(url).username, kwargs["connect_args"]["connect_timeout"]))
        return engine

    monkeypatch.setattr(admin_sessions, "create_engine", create_engine)
    monkeypatch.setattr(admin_sessions, "sessionmaker", lambda **kwargs: kwargs)
    built_engine, factory = getattr(admin_sessions, factory_name)()

    assert built_engine is engine
    assert observed == [(role, 2)]
    assert factory["bind"] is engine


def test_policy_cli_uses_admin_factory_and_commits_a_validated_draft(monkeypatch, tmp_path, capsys):
    from src.policies import admin_cli
    from src.policies.templates import policy_templates

    class SessionContext:
        def __enter__(self):
            return object()

        def __exit__(self, *_args):
            return False

    class Sessions:
        def begin(self):
            return SessionContext()

    disposed = []
    monkeypatch.setattr(
        admin_cli, "policy_admin_session_factory",
        lambda: (SimpleNamespace(dispose=lambda: disposed.append(True)), Sessions()),
    )
    draft_file = tmp_path / "draft.json"
    draft_file.write_text(
        policy_templates()[0].model_dump_json(include=set(admin_cli.PolicyDraft.model_fields))
    )
    called = []
    monkeypatch.setattr(
        admin_cli, "create_policy_draft",
        lambda db, **kwargs: called.append((db, kwargs)) or SimpleNamespace(
            policy_id="policy-a", version=1, status=SimpleNamespace(value="draft")
        ),
    )
    monkeypatch.setattr(
        "sys.argv", ["policy-admin", "create-draft", "--tenant-id", "tenant-a",
                     "--owner-id", "owner-a", "--draft-json", str(draft_file)],
    )

    admin_cli.main()

    assert called and called[0][1]["draft"].policy_id == policy_templates()[0].policy_id
    assert "Policy policy-a version 1: draft" in capsys.readouterr().out
    assert disposed == [True]


@pytest.mark.parametrize(
    ("command", "arguments", "service_name", "expected"),
    [
        (
            "activate",
            ["--tenant-id", "tenant-a", "--policy-id", "policy-a", "--version", "2",
             "--approved-by", "reviewer", "--approval-reference", "change-42",
             "--approved-at", "2026-12-16T10:00:00Z"],
            "activate_policy_version",
            {"tenant_id": "tenant-a", "policy_id": "policy-a", "version": 2,
             "approved_by": "reviewer", "approval_reference": "change-42"},
        ),
        (
            "retire",
            ["--tenant-id", "tenant-a", "--policy-id", "policy-a", "--version", "2"],
            "retire_policy_version",
            {"tenant_id": "tenant-a", "policy_id": "policy-a", "version": 2},
        ),
    ],
)
def test_policy_cli_routes_lifecycle_commands_through_policy_registry(
    monkeypatch, capsys, command, arguments, service_name, expected
):
    from src.policies import admin_cli

    class SessionContext:
        def __enter__(self):
            return object()

        def __exit__(self, *_args):
            return False

    class Sessions:
        def begin(self):
            return SessionContext()

    monkeypatch.setattr(
        admin_cli, "policy_admin_session_factory",
        lambda: (SimpleNamespace(dispose=lambda: None), Sessions()),
    )
    calls = []
    setattr(
        admin_cli,
        service_name,
        lambda _db, **kwargs: calls.append(kwargs) or SimpleNamespace(
            policy_id="policy-a", version=2, status=SimpleNamespace(value="active")
        ),
    )
    monkeypatch.setattr("sys.argv", ["policy-admin", command, *arguments])

    admin_cli.main()

    assert len(calls) == 1
    for key, value in expected.items():
        assert calls[0][key] == value
    if command == "activate":
        assert calls[0]["approved_at"].utcoffset().total_seconds() == 0
    assert "Policy policy-a version 2" in capsys.readouterr().out


def test_risk_cli_uses_admin_factory_and_appends_approval_event(monkeypatch, capsys):
    from src.risk import admin_cli

    class SessionContext:
        def __enter__(self):
            return object()

        def __exit__(self, *_args):
            return False

    class Sessions:
        def begin(self):
            return SessionContext()

    disposed = []
    monkeypatch.setattr(
        admin_cli, "risk_admin_session_factory",
        lambda: (SimpleNamespace(dispose=lambda: disposed.append(True)), Sessions()),
    )
    called = []
    monkeypatch.setattr(
        admin_cli, "record_model_event",
        lambda _db, **kwargs: called.append(kwargs) or SimpleNamespace(
            event_sequence=1, model_id="model-a", model_version=2
        ),
    )
    monkeypatch.setattr(
        "sys.argv", ["risk-admin", "approve", "--scope", "platform", "--scope-id", "platform",
                     "--model-id", "model-a", "--model-version", "2", "--actor-id", "reviewer",
                     "--approval-reference", "change-42"],
    )

    admin_cli.main()

    assert called == [{
        "model_scope": "platform", "model_scope_id": "platform", "model_id": "model-a",
        "model_version": 2, "event_type": "approved", "actor_id": "reviewer",
        "approval_reference": "change-42",
    }]
    assert "Recorded risk model approve event 1" in capsys.readouterr().out
    assert disposed == [True]


def test_risk_cli_revoke_appends_revocation_event(monkeypatch, capsys):
    from src.risk import admin_cli

    class SessionContext:
        def __enter__(self):
            return object()

        def __exit__(self, *_args):
            return False

    class Sessions:
        def begin(self):
            return SessionContext()

    monkeypatch.setattr(
        admin_cli, "risk_admin_session_factory",
        lambda: (SimpleNamespace(dispose=lambda: None), Sessions()),
    )
    calls = []
    monkeypatch.setattr(
        admin_cli, "record_model_event",
        lambda _db, **kwargs: calls.append(kwargs) or SimpleNamespace(
            event_sequence=2, model_id="model-a", model_version=2
        ),
    )
    monkeypatch.setattr(
        "sys.argv", ["risk-admin", "revoke", "--scope", "platform", "--scope-id", "platform",
                     "--model-id", "model-a", "--model-version", "2", "--actor-id", "reviewer",
                     "--approval-reference", "change-43"],
    )

    admin_cli.main()

    assert calls[0]["event_type"] == "revoked"
    assert calls[0]["approval_reference"] == "change-43"
    assert "Recorded risk model revoke event 2" in capsys.readouterr().out


def test_risk_cli_registers_validated_definition_in_admin_transaction(monkeypatch, tmp_path, capsys):
    from src.risk import admin_cli

    class SessionContext:
        def __enter__(self):
            return object()

        def __exit__(self, *_args):
            return False

    class Sessions:
        def begin(self):
            return SessionContext()

    disposed = []
    monkeypatch.setattr(
        admin_cli, "risk_admin_session_factory",
        lambda: (SimpleNamespace(dispose=lambda: disposed.append(True)), Sessions()),
    )
    definition_path = tmp_path / "model.json"
    definition_path.write_text('{"severity_mapping": {"low": 1, "medium": 2, "high": 3, "critical": 4}}')
    calls = []
    monkeypatch.setattr(
        admin_cli, "register_model_version",
        lambda _db, **kwargs: calls.append(kwargs) or SimpleNamespace(
            model_id="model-a", model_version=1, definition_fingerprint="abc123"
        ),
    )
    monkeypatch.setattr(
        "sys.argv", ["risk-admin", "register-version", "--scope", "platform",
                     "--scope-id", "platform", "--model-id", "model-a", "--model-version", "1",
                     "--scoring-contract-version", "1", "--definition-json", str(definition_path)],
    )

    admin_cli.main()

    assert calls[0]["definition"]["severity_mapping"]["critical"] == 4
    assert "Registered risk model model-a version 1" in capsys.readouterr().out
    assert disposed == [True]


@pytest.mark.parametrize(
    ("module_name", "factory_name", "command"),
    [
        ("src.policies.admin_cli", "policy_admin_session_factory", "create-draft"),
        ("src.risk.admin_cli", "risk_admin_session_factory", "register-version"),
    ],
)
def test_admin_cli_fails_closed_when_dedicated_connection_is_unavailable(
    monkeypatch, module_name, factory_name, command
):
    import importlib

    module = importlib.import_module(module_name)

    def missing():
        raise admin_sessions.AdministrativeDatabaseConfigurationError("dedicated URL required")

    monkeypatch.setattr(module, factory_name, missing)
    args = ["admin", command]
    if command == "create-draft":
        args += ["--tenant-id", "tenant", "--owner-id", "owner", "--draft-json", "draft.json"]
    else:
        args += ["--scope", "platform", "--scope-id", "platform", "--model-id", "m",
                 "--model-version", "1", "--scoring-contract-version", "1", "--definition-json", "model.json"]
    monkeypatch.setattr("sys.argv", args)

    with pytest.raises(SystemExit) as error:
        module.main()
    assert error.value.code == 2


def test_task012_admin_helpers_require_test_scoped_urls_without_global_fallback(monkeypatch):
    from scripts.task012 import common

    monkeypatch.setattr(
        settings,
        "policy_admin_database_url",
        SecretStr("postgresql+psycopg://sentinelx_policy_admin@persistent-db.invalid/sentinelx"),
    )
    monkeypatch.setattr(
        settings,
        "credential_issuer_database_url",
        SecretStr("postgresql+psycopg://sentinelx_credential_issuer@persistent-db.invalid/sentinelx"),
    )
    monkeypatch.delenv("TASK012_POLICY_ADMIN_DATABASE_URL", raising=False)
    monkeypatch.delenv("TASK012_CREDENTIAL_ISSUER_DATABASE_URL", raising=False)
    monkeypatch.setattr(
        common,
        "policy_admin_session_factory",
        lambda *_args: pytest.fail("global policy URL fallback was attempted"),
    )
    monkeypatch.setattr(
        common,
        "_credential_issuer_session_factory",
        lambda *_args: pytest.fail("global issuer URL fallback was attempted"),
    )

    with pytest.raises(RuntimeError, match="TASK012_POLICY_ADMIN_DATABASE_URL"):
        common.create_active_test_policy(
            tenant_id="tenant", policy_id="policy", owner_id="owner", approved_by="reviewer",
            approval_reference="change", draft=SimpleNamespace(),
        )
    with pytest.raises(RuntimeError, match="TASK012_CREDENTIAL_ISSUER_DATABASE_URL"):
        common.producer_headers("tenant", "agent")
