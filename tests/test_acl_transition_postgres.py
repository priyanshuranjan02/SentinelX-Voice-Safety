"""Opt-in, transactional ACL transition checks on a dedicated local sentinelx_test.

Requires psql and TEST_ACL_TRANSITION_DATABASE_URL for a disposable superuser
connection. All changes are rolled back, including on psql errors.
"""

import os
from pathlib import Path
import re
import shutil
import subprocess
import uuid

import pytest
from sqlalchemy import create_engine, text

from postgres_test_support import validate_test_database_url
from src.core.config import settings


ROOT = Path(__file__).resolve().parents[1]
URL = os.getenv("TEST_ACL_TRANSITION_DATABASE_URL")
GRANTS = ("api", "runtime", "credential-issuer", "policy-admin", "risk-admin", "provisioning")

# Snapshot ACLs, not application data or credentials.
ACL_SNAPSHOT = """
SELECT kind, object_oid, sub_id, acl FROM (
  SELECT 'relation' AS kind, c.oid AS object_oid, 0 AS sub_id, c.relacl::text AS acl
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'
  UNION ALL
  SELECT 'column', c.oid, a.attnum, a.attacl::text
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND a.attnum > 0 AND NOT a.attisdropped
  UNION ALL
  SELECT 'routine', p.oid, 0, p.proacl::text FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
  UNION ALL
  SELECT 'schema', oid, 0, nspacl::text FROM pg_namespace WHERE nspname = 'public'
  UNION ALL
  SELECT 'database', oid, 0, datacl::text FROM pg_database WHERE datname = current_database()
  UNION ALL
  SELECT 'default', oid, 0, defaclacl::text FROM pg_default_acl
) acl_state ORDER BY kind, object_oid, sub_id
"""


@pytest.fixture
def acl_database():
    if not URL or not shutil.which("psql"):
        pytest.skip("requires psql and an explicit TEST_ACL_TRANSITION_DATABASE_URL")
    url = validate_test_database_url(URL, settings.database_url, required_database="sentinelx_test")
    if url.host not in ("localhost", "127.0.0.1", "::1") or url.query:
        pytest.fail("ACL transition test requires a direct loopback URL without query parameters")
    engine = create_engine(url, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as connection:
            if connection.scalar(text("SELECT current_database()")) != "sentinelx_test":
                pytest.fail("ACL transition test requires sentinelx_test")
            if not connection.scalar(text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")):
                pytest.fail("ACL transition test requires a disposable database superuser")
        yield engine, url
    finally:
        engine.dispose()


def _run_psql(url, script, *actions):
    # Avoid inherited PG settings and never pass credentials on the command line.
    env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    env.update(LC_ALL="C", PGHOST=url.host, PGPORT=str(url.port or 5432), PGDATABASE=url.database,
               PGUSER=url.username or "", PGPASSWORD=url.password or "", PGCONNECT_TIMEOUT="5")
    return subprocess.run(
        ["psql", "-X", "-q", "-w", "-v", "ON_ERROR_STOP=1", *actions],
        cwd=ROOT / "scripts", input=script, text=True, capture_output=True,
        env=env, timeout=180, check=False,
    )


def _expect_error(url, script, message, *actions):
    result = _run_psql(url, script, *actions)
    assert result.returncode == 3, result.stderr
    assert any(line.partition("ERROR:")[2].strip() == message for line in result.stderr.splitlines()), result.stderr
    return result.stdout


def _snapshot(engine):
    with engine.connect() as connection:
        return connection.execute(text(ACL_SNAPSHOT)).all()


@pytest.fixture
def rollback_marker(acl_database):
    # A committed schema survives psql disconnect. A temporary table would
    # disappear even on commit and could not prove transaction rollback.
    engine, _ = acl_database
    name = f"sentinelx_guard_{uuid.uuid4().hex}"
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT to_regnamespace(:name)"), {"name": name}) is None
    try:
        yield name
    finally:
        # Clean up only this unique, empty marker if a regression committed it.
        with engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA IF EXISTS "{name}"'))


@pytest.mark.parametrize("nested", [False, True], ids=["direct-file", "parent-include"])
@pytest.mark.parametrize(
    "filename,database_name,message",
    [
        ("postgres-grant-runtime.sql", None, "supply the target database with -v database_name=<database>"),
        ("postgres-grant-runtime.sql", "wrong_target", "connected database does not match database_name"),
        ("postgres-normalize-application-acls.sql", "sentinelx_test",
         "application_role must be set by the including grant script"),
        ("postgres-assert-application-acls.sql", "sentinelx_test", "application_role is required"),
    ],
)
def test_guard_error_stops_psql_and_rolls_back(
    acl_database, rollback_marker, nested, filename, database_name, message,
):
    engine, url = acl_database
    before = _snapshot(engine)
    actions = ["--single-transaction"]
    if database_name is not None:
        actions.extend(["-v", f"database_name={database_name}"])
    actions.extend([
        "-c", f'CREATE SCHEMA "{rollback_marker}"',
        "-c", f"SELECT 'MARKER_VISIBLE' WHERE to_regnamespace('{rollback_marker}') IS NOT NULL",
        "-f", "-" if nested else filename,
        "-c", "SELECT 'NEXT_ACTION_EXECUTED'",
    ])
    parent = f"\\ir {filename}\n\\echo PARENT_CONTINUED\n" if nested else ""
    stdout = _expect_error(url, parent, message, *actions)
    assert "MARKER_VISIBLE" in stdout
    assert "PARENT_CONTINUED" not in stdout
    assert "NEXT_ACTION_EXECUTED" not in stdout
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT to_regnamespace(:name)"), {"name": rollback_marker}) is None
    assert _snapshot(engine) == before


@pytest.mark.parametrize("nested", [False, True], ids=["direct-file", "parent-include"])
def test_correct_target_reaches_grant_postcondition(acl_database, nested):
    engine, url = acl_database
    before = _snapshot(engine)
    filename = "postgres-grant-runtime.sql"
    parent = f"\\ir {filename}\n\\echo PARENT_CONTINUED\n" if nested else ""
    result = _run_psql(
        url, parent, "-v", "database_name=sentinelx_test", "-c", "BEGIN",
        "-f", "-" if nested else filename,
        "-c", "SELECT 'POSTCONDITION_REACHED' "
              "WHERE current_setting('sentinelx.acl_target_role') = 'sentinelx_runtime' "
              "AND jsonb_array_length(current_setting('sentinelx.expected_acl')::jsonb) > 0",
        "-c", "ROLLBACK",
    )
    assert result.returncode == 0, result.stderr
    assert "POSTCONDITION_REACHED" in result.stdout
    assert ("PARENT_CONTINUED" in result.stdout) == nested
    assert _snapshot(engine) == before


def test_acl_transition_is_idempotent_and_rolls_back(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    includes = "".join(rf"\ir postgres-grant-{name}.sql" + "\n" for name in GRANTS)
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
GRANT DELETE ON public.finding_cases TO sentinelx_runtime;
GRANT SELECT (cookie_hash) ON public.operator_sessions TO PUBLIC;
""" + includes + """
DO $$ BEGIN
  IF has_table_privilege('sentinelx_runtime', 'public.finding_cases', 'DELETE')
     OR has_column_privilege('sentinelx_runtime', 'public.operator_sessions', 'cookie_hash', 'SELECT')
     OR has_table_privilege('sentinelx_api', 'public.operator_sessions', 'UPDATE') THEN
    RAISE EXCEPTION 'legacy privileges remain';
  END IF;
END $$;
""" + includes + "ROLLBACK;\n"
    assert _run_psql(url, script).returncode == 0, "transactional ACL transition failed"
    assert _snapshot(engine) == before


def test_acl_transition_failure_rolls_back(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
\ir postgres-grant-api.sql
SELECT 1 / 0;
ROLLBACK;
"""
    _expect_error(url, script, "division by zero")
    assert _snapshot(engine) == before


def test_grant_script_requires_transaction(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"\set database_name sentinelx_test" + "\n" + r"\ir postgres-grant-api.sql" + "\n"
    _expect_error(url, script, "SAVEPOINT can only be used in transaction blocks")
    assert _snapshot(engine) == before


def test_acl_postcondition_rejects_grant_option_and_rolls_back(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
\ir postgres-grant-api.sql
GRANT SELECT ON public.conversations TO sentinelx_api WITH GRANT OPTION;
\set application_role sentinelx_api
\ir postgres-assert-application-acls.sql
ROLLBACK;
"""
    _expect_error(url, script, "unexpected table privilege: SELECT on conversations for sentinelx_api")
    assert _snapshot(engine) == before


def test_acl_scope_rejects_unreviewed_objects_and_rolls_back(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
CREATE TABLE public.sentinelx_acl_unreviewed_test (id integer);
\ir postgres-grant-api.sql
ROLLBACK;
"""
    _expect_error(url, script, "unsupported public relation sentinelx_acl_unreviewed_test")
    assert _snapshot(engine) == before
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT to_regclass('public.sentinelx_acl_unreviewed_test')")) is None


def test_scope_preflight_accepts_legacy_owner_but_strict_check_rejects(acl_database):
    engine, url = acl_database
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
CREATE ROLE sentinelx_legacy_acl_test NOLOGIN;
GRANT CREATE ON SCHEMA public TO sentinelx_legacy_acl_test;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_legacy_acl_test
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_legacy_acl_test
  GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
ALTER TABLE public.voice_events OWNER TO sentinelx_legacy_acl_test;
ALTER SEQUENCE public.voice_events_id_seq OWNER TO sentinelx_legacy_acl_test;
ALTER FUNCTION public.guard_operator_access_events() OWNER TO sentinelx_legacy_acl_test;
\ir postgres-assert-supported-acl-scope.sql
\echo SCOPE_VALIDATION_PASSED
\ir postgres-assert-supported-ownership.sql
ROLLBACK;
"""
    result = _run_psql(url, script)
    output = result.stdout + result.stderr
    assert result.returncode == 3
    assert "SCOPE_VALIDATION_PASSED" in result.stdout
    assert "public relation voice_events must be owned by sentinelx_migrator" in output
    with engine.connect() as connection:
        owner = connection.scalar(text(
            "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='public.voice_events'::regclass"
        ))
        assert owner == "sentinelx_migrator"


def test_new_role_cannot_gain_legacy_exception_by_owning_supported_object(acl_database):
    _, url = acl_database
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
CREATE ROLE sentinelx_new_owner_test NOLOGIN;
GRANT CREATE ON SCHEMA public TO sentinelx_new_owner_test;
ALTER TABLE public.voice_events OWNER TO sentinelx_new_owner_test;
\ir postgres-assert-supported-acl-scope.sql
\echo SCOPE_VALIDATION_PASSED
\ir postgres-assert-supported-creator-acls.sql
ROLLBACK;
"""
    result = _run_psql(url, script)
    output = result.stdout + result.stderr
    assert result.returncode == 3
    assert "SCOPE_VALIDATION_PASSED" in result.stdout
    assert "supported public objects have a non-migrator owner; run the explicit ownership transition" in output


@pytest.mark.parametrize(
    "default_grant",
    [
        "ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT SELECT ON TABLES TO sentinelx_runtime;",
        "ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT SELECT ON TABLES TO PUBLIC;",
        "ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT USAGE ON SEQUENCES TO PUBLIC;",
        "ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT USAGE ON TYPES TO sentinelx_runtime;",
        "ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator IN SCHEMA public GRANT USAGE ON TYPES TO PUBLIC;",
        # Keep a real global override. Restoring just PUBLIC USAGE can remove the catalog row.
        r"""
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator REVOKE USAGE ON TYPES FROM sentinelx_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT USAGE ON TYPES TO PUBLIC;
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) a
    WHERE d.defaclrole = 'sentinelx_migrator'::regrole AND d.defaclnamespace = 0
      AND d.defaclobjtype = 'T' AND a.grantee = 0 AND a.privilege_type = 'USAGE'
      AND NOT a.is_grantable
  ) THEN RAISE EXCEPTION 'missing explicit global PUBLIC type override'; END IF;
END $$;
""",
    ],
    ids=("application-role", "public-table", "public-sequence", "application-type",
         "schema-public-type", "global-public-type"),
)
def test_creator_check_rejects_unsafe_default_acls(acl_database, default_grant):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
GRANT CREATE ON SCHEMA public TO sentinelx_migrator;
\ir postgres-assert-supported-creator-acls.sql
\echo BASELINE_PASSED
""" + default_grant + r"""
\ir postgres-assert-supported-creator-acls.sql
ROLLBACK;
"""
    stdout = _expect_error(
        url, script, "unsupported public object creator has unsafe application/PUBLIC default ACLs"
    )
    assert "BASELINE_PASSED" in stdout
    assert _snapshot(engine) == before


def test_creator_accepts_implicit_type_usage_but_postcondition_rejects_it(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""
BEGIN;
\set application_role sentinelx_api
\ir postgres-assert-application-acls.sql
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT USAGE ON TYPES TO PUBLIC;
DO $$ BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_default_acl WHERE defaclrole = 'sentinelx_migrator'::regrole
      AND defaclnamespace = 0 AND defaclobjtype = 'T'
  ) OR NOT EXISTS (
    SELECT 1 FROM aclexplode(acldefault('T', 'sentinelx_migrator'::regrole)) a
    WHERE a.grantee = 0 AND a.privilege_type = 'USAGE' AND NOT a.is_grantable
  ) OR NOT has_schema_privilege('sentinelx_migrator', 'public', 'CREATE')
  THEN RAISE EXCEPTION 'expected implicit type default for active migrator'; END IF;
END $$;
\ir postgres-assert-supported-creator-acls.sql
\echo IMPLICIT_TYPE_ACCEPTED
\ir postgres-assert-application-acls.sql
ROLLBACK;
"""
    stdout = _expect_error(url, script, "unexpected migrator default ACL for application roles or PUBLIC")
    assert "IMPLICIT_TYPE_ACCEPTED" in stdout
    assert _snapshot(engine) == before


def test_creator_rejects_synthetic_grantable_public_type_default(acl_database):
    # PUBLIC cannot receive WITH GRANT OPTION via GRANT. Substitute only
    # the built-in ACL source, without writing a synthetic catalog entry.
    engine, url = acl_database
    before = _snapshot(engine)
    guard = (ROOT / "scripts/postgres-assert-supported-creator-acls.sql").read_text()
    source = "acldefault(kinds.acl_kind, creator.oid)"
    assert guard.count(source) == 1

    def synthetic_guard(grantable: bool) -> str:
        return guard.replace(source, f"""
        CASE WHEN kinds.default_kind = 'T' AND creator.rolname = current_user
             THEN ARRAY[makeaclitem(0::oid, creator.oid, 'USAGE', {str(grantable).lower()})]
             ELSE acldefault(kinds.acl_kind, creator.oid) END
        """)

    # A fresh creator has no global override that could mask the fallback
    # inside COALESCE. Feed both variants directly to the same psql session.
    script = r"""
BEGIN;
SELECT 'sentinelx_acl_type_test_' || pg_backend_pid() AS test_creator \gset
CREATE ROLE :"test_creator" NOLOGIN NOSUPERUSER;
GRANT CREATE ON SCHEMA public TO :"test_creator";
SET LOCAL ROLE :"test_creator";
"""
    script += synthetic_guard(False) + "\n\\echo NON_GRANTABLE_ACCEPTED\n"
    script += synthetic_guard(True) + "\nROLLBACK;\n"
    stdout = _expect_error(
        url, script, "unsupported public object creator has unsafe application/PUBLIC default ACLs"
    )
    assert "NON_GRANTABLE_ACCEPTED" in stdout
    assert _snapshot(engine) == before


def test_postcondition_rejects_application_type_default(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""
BEGIN;
\set application_role sentinelx_api
\ir postgres-assert-application-acls.sql
\echo BASELINE_PASSED
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT USAGE ON TYPES TO sentinelx_runtime;
\ir postgres-assert-application-acls.sql
ROLLBACK;
"""
    stdout = _expect_error(url, script, "unexpected migrator default ACL for application roles or PUBLIC")
    assert "BASELINE_PASSED" in stdout
    assert _snapshot(engine) == before


def test_creator_check_accepts_ordinary_public_routine_execute(acl_database):
    _, url = acl_database
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
GRANT CREATE ON SCHEMA public TO sentinelx_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_roles r
    LEFT JOIN pg_default_acl d ON d.defaclrole = r.oid AND d.defaclnamespace = 0 AND d.defaclobjtype = 'f'
    CROSS JOIN LATERAL aclexplode(COALESCE(d.defaclacl, acldefault('f', r.oid))) a
    WHERE r.rolname = 'sentinelx_migrator' AND a.grantee = 0
      AND a.privilege_type = 'EXECUTE' AND NOT a.is_grantable
  ) THEN RAISE EXCEPTION 'missing ordinary routine default'; END IF;
END $$;
\ir postgres-assert-supported-creator-acls.sql
\echo CREATOR_ACL_VALIDATION_PASSED
ROLLBACK;
"""
    result = _run_psql(url, script)
    output = result.stdout + result.stderr
    assert result.returncode == 0, result.stderr
    assert "CREATOR_ACL_VALIDATION_PASSED" in output


def test_creator_failure_rolls_back_bootstrap_transaction_changes(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_acl_rollback_marker'")) is None
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
\ir postgres-assert-supported-creator-acls.sql
\echo BASELINE_PASSED
CREATE ROLE sentinelx_acl_rollback_marker NOLOGIN;
GRANT CREATE ON SCHEMA public TO sentinelx_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_migrator GRANT SELECT ON TABLES TO sentinelx_runtime;
\set ECHO queries
\ir postgres-create-roles.sql
ROLLBACK;
"""
    stdout = _expect_error(
        url, script, "unsupported public object creator has unsafe application/PUBLIC default ACLs"
    )
    assert "BASELINE_PASSED" in stdout
    # ECHO queries records submitted statements even if the transaction rolls back.
    assert "unsupported public object creator" in stdout
    assert "CREATE ROLE %I" not in stdout
    assert "REVOKE CREATE" not in stdout
    assert "ALTER DEFAULT PRIVILEGES" not in stdout
    assert _snapshot(engine) == before
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_acl_rollback_marker'")) is None


def test_scope_only_validation_is_read_only_and_separate_from_creator_acl_checks():
    scope = (ROOT / "scripts/postgres-assert-supported-acl-scope.sql").read_text()
    creator_checks = (ROOT / "scripts/postgres-assert-supported-creator-acls.sql").read_text()
    bootstrap = (ROOT / "scripts/postgres-create-roles.sql").read_text()
    normalizer = (ROOT / "scripts/postgres-normalize-application-acls.sql").read_text()
    assert "relowner" not in scope and "proowner" not in scope
    assert "has_schema_privilege" not in scope and "pg_default_acl" not in scope
    assert not re.search(r"\b(?:ALTER|GRANT|REVOKE|CREATE|DROP)\s+", re.sub(r"--[^\n]*", "", scope), re.I)
    assert "acl.privilege_type = 'EXECUTE'" in creator_checks
    assert "NOT acl.is_grantable" in creator_checks
    assert "acl.grantee IN (SELECT oid FROM pg_roles WHERE rolname = ANY(app_roles))" in creator_checks
    assert "sentinelx_allow_legacy_owner_defaults" not in creator_checks
    assert bootstrap.index("postgres-assert-supported-acl-scope.sql") < bootstrap.index(
        "postgres-assert-supported-creator-acls.sql"
    ) < bootstrap.index("postgres-assert-supported-ownership.sql") < bootstrap.index("CREATE ROLE")
    assert "sentinelx_allow_legacy_owner_defaults" not in bootstrap
    assert "sentinelx_allow_legacy_owner_defaults" not in normalizer
    assert normalizer.index("postgres-assert-supported-acl-scope.sql") < normalizer.index(
        "postgres-assert-supported-ownership.sql"
    ) < normalizer.index("postgres-assert-supported-creator-acls.sql") < normalizer.index(
        "REVOKE ALL PRIVILEGES ON ALL TABLES"
    )



def test_scope_failure_precedes_bootstrap_changes(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""\set ON_ERROR_STOP on
\set database_name sentinelx_test
BEGIN;
CREATE TABLE public.sentinelx_acl_unsupported (id integer);
\ir postgres-create-roles.sql
ROLLBACK;
"""
    result = _run_psql(url, script)
    output = result.stdout + result.stderr
    assert result.returncode == 3
    assert "unsupported public relation sentinelx_acl_unsupported" in output
    assert _snapshot(engine) == before
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT to_regclass('public.sentinelx_acl_unsupported')")) is None


@pytest.mark.parametrize("create_object", [False, True], ids=["unrelated", "new-supported-name"])
def test_unsupported_creator_is_always_rejected(acl_database, create_object):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""\set database_name sentinelx_test
BEGIN;
\ir postgres-assert-supported-creator-acls.sql
CREATE ROLE sentinelx_acl_creator_test NOLOGIN;
GRANT CREATE ON SCHEMA public TO sentinelx_acl_creator_test;
"""
    if create_object:
        # Exercise the creator guard directly. The renamed original would
        # independently trip the scope guard. Both DDL statements roll back.
        script += """
ALTER TABLE public.alembic_version RENAME TO sentinelx_acl_original_version;
SET LOCAL ROLE sentinelx_acl_creator_test;
CREATE TABLE public.alembic_version (version_num varchar(32) PRIMARY KEY);
RESET ROLE;
"""
        message = "supported public objects have a non-migrator owner; run the explicit ownership transition"
    else:
        message = "unexpected public schema creator; review schema privileges"
    script += r"""
\set sentinelx_allow_legacy_owner_defaults on
\ir postgres-assert-supported-creator-acls.sql
ROLLBACK;
"""
    _expect_error(url, script, message)
    assert _snapshot(engine) == before


def test_reviewed_transition_allows_bootstrap_and_preserves_other_defaults(acl_database):
    engine, url = acl_database
    before = _snapshot(engine)
    script = r"""\set database_name sentinelx_test
BEGIN;
CREATE ROLE sentinelx_acl_transition_test NOLOGIN;
GRANT CREATE ON SCHEMA public TO sentinelx_acl_transition_test;
ALTER DEFAULT PRIVILEGES FOR ROLE sentinelx_acl_transition_test GRANT SELECT ON TABLES TO PUBLIC;
ALTER TABLE public.voice_events OWNER TO sentinelx_acl_transition_test;
ALTER FUNCTION public.guard_operator_access_events() OWNER TO sentinelx_acl_transition_test;
DO $$ BEGIN
  IF (SELECT relowner FROM pg_class WHERE oid = 'public.voice_events'::regclass)
       <> 'sentinelx_acl_transition_test'::regrole
     OR (SELECT relowner FROM pg_class WHERE oid = 'public.voice_events_id_seq'::regclass)
       <> 'sentinelx_acl_transition_test'::regrole
     OR (SELECT proowner FROM pg_proc WHERE oid = 'public.guard_operator_access_events()'::regprocedure)
       <> 'sentinelx_acl_transition_test'::regrole THEN
    RAISE EXCEPTION 'legacy ownership setup failed';
  END IF;
END $$;
\ir postgres-assert-supported-acl-scope.sql
\ir postgres-transition-ownership.sql
REVOKE CREATE ON SCHEMA public FROM sentinelx_acl_transition_test;
\ir postgres-assert-supported-ownership.sql
\ir postgres-create-roles.sql
"""
    script += "".join(rf"\ir postgres-grant-{name}.sql" + "\n" for name in GRANTS)
    script += r"""
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_default_acl d CROSS JOIN LATERAL aclexplode(d.defaclacl) a
    WHERE d.defaclrole = 'sentinelx_acl_transition_test'::regrole
      AND d.defaclobjtype = 'r' AND d.defaclnamespace = 0
      AND a.grantee = 0 AND a.privilege_type = 'SELECT'
  ) THEN RAISE EXCEPTION 'unrelated default ACL changed'; END IF;
END $$;
\echo TRANSITION_VERIFIED
ROLLBACK;
"""
    result = _run_psql(url, script)
    assert result.returncode == 0, result.stderr
    assert "TRANSITION_VERIFIED" in result.stdout
    assert _snapshot(engine) == before
