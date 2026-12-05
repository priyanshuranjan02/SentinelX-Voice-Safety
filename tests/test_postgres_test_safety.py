"""Unit tests for disposable PostgreSQL URL validation."""

import pytest

from postgres_test_support import validate_test_database_url

APP_URL = "postgresql+psycopg://app:secret@db.internal:5432/sentinelx"


def test_test_database_url_must_be_explicit():
    with pytest.raises(ValueError, match="Set TEST_DATABASE_URL"):
        validate_test_database_url(None, APP_URL)


def test_application_database_is_rejected_even_with_host_alias():
    same_db_different_alias = "postgresql+psycopg://test:secret@localhost:5432/sentinelx"
    with pytest.raises(ValueError, match="application's configured database"):
        validate_test_database_url(same_db_different_alias, APP_URL)


def test_database_name_must_look_disposable():
    with pytest.raises(ValueError, match="database name must include"):
        validate_test_database_url(
            "postgresql+psycopg://test:secret@localhost:5432/customerdata",
            APP_URL,
        )


def test_explicit_override_allows_a_nonstandard_disposable_database_name():
    url = validate_test_database_url(
        "postgresql+psycopg://test:secret@localhost:5432/customerdata",
        APP_URL,
        allow_nondisposable=True,
    )
    assert url.database == "customerdata"


def test_explicit_override_can_allow_application_database():
    url = validate_test_database_url(
        APP_URL,
        APP_URL,
        allow_nondisposable=True,
    )
    assert url.database == "sentinelx"


def test_non_postgresql_urls_are_rejected():
    with pytest.raises(ValueError, match="must use PostgreSQL"):
        validate_test_database_url("sqlite:///sentinelx_test.db", APP_URL)


def test_unqualified_postgres_url_uses_declared_psycopg_driver():
    url = validate_test_database_url(
        "postgresql://test:secret@localhost:5432/sentinelx_test",
        APP_URL,
    )
    assert url.drivername == "postgresql+psycopg"


def test_integration_fixture_can_require_exact_disposable_database():
    with pytest.raises(ValueError, match="must target the explicitly approved database 'sentinelx_test'"):
        validate_test_database_url(
            "postgresql+psycopg://test:secret@localhost:5432/sentinelx_other_test",
            APP_URL,
            required_database="sentinelx_test",
        )


def test_required_database_does_not_override_application_database_protection():
    app_test_url = "postgresql+psycopg://app:secret@db.internal:5432/sentinelx_test"
    with pytest.raises(ValueError, match="application's configured database"):
        validate_test_database_url(
            app_test_url,
            app_test_url,
            allow_nondisposable=True,
            required_database="sentinelx_test",
        )
