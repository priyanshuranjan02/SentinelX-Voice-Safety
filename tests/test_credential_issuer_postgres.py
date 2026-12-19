"""Live least-privilege checks for the dedicated credential issuer login."""

import os
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from postgres_test_support import validate_test_database_url
from src.core.config import settings
from src.facts.credentials import (
    _digest,
    issue_producer_credential,
    revoke_producer_credential,
    rotate_producer_credential,
)


def test_actual_credential_issuer_login_lifecycle_and_least_privilege():
    admin_database_url = os.getenv("TEST_DATABASE_URL")
    issuer_database_url = os.getenv("TEST_CREDENTIAL_ISSUER_DATABASE_URL")
    if not admin_database_url:
        pytest.skip("requires TEST_DATABASE_URL for disposable sentinelx_test")
    if not issuer_database_url:
        pytest.skip(
            "requires TEST_CREDENTIAL_ISSUER_DATABASE_URL for "
            "sentinelx_credential_issuer on sentinelx_test"
        )

    # Validate both configured targets before opening a connection. The admin
    # URL is used only as a disposable-database safety check; credential
    # lifecycle operations below use the dedicated issuer login exclusively.
    validate_test_database_url(
        admin_database_url, settings.database_url, required_database="sentinelx_test"
    )
    safe_issuer_url = validate_test_database_url(
        issuer_database_url, settings.database_url, required_database="sentinelx_test"
    )
    if make_url(safe_issuer_url).username != "sentinelx_credential_issuer":
        pytest.fail("TEST_CREDENTIAL_ISSUER_DATABASE_URL must use sentinelx_credential_issuer")

    engine = create_engine(
        safe_issuer_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"},
    )
    connection = None
    outer_transaction = None
    db = None
    pepper = b"c" * 32
    try:
        connection = engine.connect()
        outer_transaction = connection.begin()
        connection.execute(text("SET LOCAL search_path TO public"))
        assert connection.scalar(text("SELECT current_user")) == "sentinelx_credential_issuer"
        assert connection.scalar(text("SELECT current_schema()")) == "public"

        # The credential functions own db.begin() scopes. This join mode keeps
        # each of those commits inside a savepoint owned by the outer test
        # transaction, which is always rolled back below.
        db = Session(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )

        def table_privilege(privilege: str) -> bool:
            return connection.scalar(text(
                "SELECT has_table_privilege(current_user, "
                "'public.producer_credentials', :privilege)"
            ), {"privilege": privilege})

        assert table_privilege("SELECT") is True
        assert table_privilege("INSERT") is True
        assert table_privilege("UPDATE") is False
        assert table_privilege("DELETE") is False
        assert connection.scalar(text(
            "SELECT has_schema_privilege(current_user, 'public', 'USAGE')"
        )) is True
        assert connection.scalar(text(
            "SELECT has_schema_privilege(current_user, 'public', 'CREATE')"
        )) is False

        update_columns = (
            "credential_id",
            "tenant_id",
            "agent_id",
            "name",
            "secret_hash",
            "created_at",
            "expires_at",
            "revoked_at",
        )
        for column in update_columns:
            expected = column == "revoked_at"
            assert connection.scalar(text(
                "SELECT has_column_privilege(current_user, "
                "'public.producer_credentials', :column_name, 'UPDATE')"
            ), {"column_name": column}) is expected, (
                f"unexpected effective UPDATE privilege on producer_credentials.{column}"
            )

        suffix = uuid.uuid4().hex
        tenant_id = f"credential-issuer-tenant-{suffix}"
        agent_id = f"credential-issuer-agent-{suffix}"
        issued = issue_producer_credential(
            db,
            tenant_id=tenant_id,
            agent_id=agent_id,
            name=f"credential-{suffix}",
            pepper=pepper,
        )
        original_secret = issued.token.partition(".")[2]
        assert original_secret

        original = connection.execute(text(
            "SELECT credential_id, tenant_id, agent_id, name, secret_hash, "
            "created_at, expires_at, revoked_at "
            "FROM public.producer_credentials WHERE credential_id = :credential_id"
        ), {"credential_id": issued.credential_id}).mappings().one()
        assert original["tenant_id"] == tenant_id
        assert original["agent_id"] == agent_id
        assert original["name"] == f"credential-{suffix}"
        assert original["secret_hash"] == _digest(pepper, issued.credential_id, original_secret)
        assert original["secret_hash"] != original_secret
        assert original["revoked_at"] is None

        rotated = rotate_producer_credential(
            db,
            issued.credential_id,
            tenant_id=tenant_id,
            agent_id=agent_id,
            name=f"credential-rotated-{suffix}",
            pepper=pepper,
        )
        old_after_rotation = connection.execute(text(
            "SELECT credential_id, tenant_id, agent_id, name, secret_hash, "
            "created_at, expires_at, revoked_at "
            "FROM public.producer_credentials WHERE credential_id = :credential_id"
        ), {"credential_id": issued.credential_id}).mappings().one()
        for column in ("credential_id", "tenant_id", "agent_id", "name", "secret_hash", "created_at", "expires_at"):
            assert old_after_rotation[column] == original[column]
        assert old_after_rotation["revoked_at"] is not None

        rotated_secret = rotated.token.partition(".")[2]
        replacement = connection.execute(text(
            "SELECT credential_id, tenant_id, agent_id, name, secret_hash, "
            "created_at, expires_at, revoked_at "
            "FROM public.producer_credentials WHERE credential_id = :credential_id"
        ), {"credential_id": rotated.credential_id}).mappings().one()
        assert rotated.credential_id != issued.credential_id
        assert replacement["tenant_id"] == tenant_id
        assert replacement["agent_id"] == agent_id
        assert replacement["name"] == f"credential-rotated-{suffix}"
        assert replacement["secret_hash"] == _digest(pepper, rotated.credential_id, rotated_secret)
        assert replacement["secret_hash"] != rotated_secret
        assert replacement["revoked_at"] is None

        assert revoke_producer_credential(db, rotated.credential_id) is True
        replacement_after_revoke = connection.execute(text(
            "SELECT credential_id, tenant_id, agent_id, name, secret_hash, "
            "created_at, expires_at, revoked_at "
            "FROM public.producer_credentials WHERE credential_id = :credential_id"
        ), {"credential_id": rotated.credential_id}).mappings().one()
        for column in ("credential_id", "tenant_id", "agent_id", "name", "secret_hash", "created_at", "expires_at"):
            assert replacement_after_revoke[column] == replacement[column]
        assert replacement_after_revoke["revoked_at"] is not None

        denied_updates = {
            "credential_id": "pc_" + ("0" * 32),
            "tenant_id": tenant_id + "-changed",
            "agent_id": agent_id + "-changed",
            "name": f"changed-{suffix}",
            "secret_hash": "f" * 64,
            "created_at": "2000-01-01T00:00:00Z",
            "expires_at": "2099-01-01T00:00:00Z",
        }
        for column, value in denied_updates.items():
            assignment = "now()" if column in {"created_at", "expires_at"} else ":value"
            with db.begin():
                with pytest.raises(DBAPIError) as denied:
                    with db.begin_nested():
                        db.execute(text(
                            f"UPDATE public.producer_credentials SET {column} = {assignment} "
                            "WHERE credential_id = :credential_id"
                        ), {"value": value, "credential_id": issued.credential_id})
                assert getattr(denied.value.orig, "sqlstate", None) == "42501"

        with db.begin():
            with pytest.raises(DBAPIError) as denied_delete:
                with db.begin_nested():
                    db.execute(text(
                        "DELETE FROM public.producer_credentials "
                        "WHERE credential_id = :credential_id"
                    ), {"credential_id": issued.credential_id})
            assert getattr(denied_delete.value.orig, "sqlstate", None) == "42501"
    finally:
        try:
            if db is not None:
                db.close()
        finally:
            try:
                if outer_transaction is not None and outer_transaction.is_active:
                    outer_transaction.rollback()
            finally:
                try:
                    if connection is not None:
                        connection.close()
                finally:
                    engine.dispose()
