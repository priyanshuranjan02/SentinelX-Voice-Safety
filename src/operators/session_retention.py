"""One operator-approved batch of credential erasure. Never delete session history."""

import argparse
from datetime import timedelta
import json
import os

from sqlalchemy import create_engine, func, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from src.db.models import OperatorSession

ROLE = "sentinelx_session_retention"
CLEARED = "retention-cleared"
# Only the two known token formats qualify. Retry leases, terminal/manual
# review markers, already-cleared rows and future formats are left untouched.
CIPHERTEXT = r"^(v1\.[0-9a-f]{32}\.)?gAAAA[A-Za-z0-9_-]{93,}={0,2}$"


def _batch(connection, *, retention_days, execute=False, batch_size=100):
    if type(retention_days) is not int or retention_days <= 0:
        raise ValueError("A positive approved retention period is required")
    if type(batch_size) is not int or not 1 <= batch_size <= 1000:
        raise ValueError("Batch size must be between 1 and 1000")
    now = connection.scalar(select(func.current_timestamp()))
    cutoff = now - timedelta(days=retention_days)
    table = OperatorSession.__table__
    c = table.c
    # Revocation starts a new clock even if the absolute expiry was earlier.
    # An idle timeout alone is not a permanent disposition.
    ended = func.coalesce(c.revoked_at, c.expires_at)
    eligible = (ended <= cutoff) & c.refresh_token_encrypted.regexp_match(CIPHERTEXT)
    candidates = (
        select(c.session_id).where(eligible)
        .order_by(ended, c.session_id).limit(batch_size)
    )
    if execute:
        # Keep selection, lock and erasure in one statement. A competing
        # logout/refresh is skipped or its updated disposition is rechecked.
        result = connection.execute(
            update(table)
            .where(eligible, c.session_id.in_(candidates.with_for_update(skip_locked=True)))
            .values(access_token_encrypted=CLEARED, refresh_token_encrypted=CLEARED)
        )
        count = result.rowcount
    else:
        count = connection.scalar(select(func.count()).select_from(candidates.subquery()))
    return {"mode": "execute" if execute else "dry-run", "retention_days": retention_days,
            "batch_size": batch_size, "cutoff": cutoff.isoformat(), "count": count}


def _verify_target(connection, database, *, schema="public"):
    from src.operators.access import require_safe_runtime_role

    if connection.execute(text(
        "SELECT current_database(), session_user, current_user"
    )).one() != (database, ROLE, ROLE):
        raise ValueError("Unexpected maintenance target")
    require_safe_runtime_role(connection, expected_role=ROLE, protected_tables=("operator_sessions",),
                              protected_schema=schema)
    params = {"relation": f"{schema}.operator_sessions"}
    columns = connection.execute(text("""
        SELECT attname,
               has_column_privilege(attrelid, attnum, 'SELECT') AS readable,
               has_column_privilege(attrelid, attnum, 'UPDATE') AS writable
        FROM pg_attribute
        WHERE attrelid = to_regclass(:relation)
          AND attnum > 0 AND NOT attisdropped
    """), params).all()
    safe = connection.scalar(text("""
        SELECT pg_get_userbyid(relowner) = 'sentinelx_migrator'
          AND NOT has_table_privilege(oid, 'DELETE, INSERT, TRUNCATE, REFERENCES, TRIGGER')
          AND NOT has_any_column_privilege(oid, 'INSERT, REFERENCES, SELECT WITH GRANT OPTION, UPDATE WITH GRANT OPTION')
        FROM pg_class WHERE oid = to_regclass(:relation) AND relkind = 'r'
    """), params)
    if (not safe or {r.attname for r in columns if r.readable} != {
        "session_id", "expires_at", "revoked_at", "refresh_token_encrypted",
    } or {r.attname for r in columns if r.writable} != {
        "access_token_encrypted", "refresh_token_encrypted",
    }):
        raise ValueError("Unexpected maintenance privileges or ownership")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--database", required=True)
    parser.add_argument("--retention-days", required=True, type=int)
    parser.add_argument("--batch-size", default=100, type=int)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if args.retention_days <= 0 or not 1 <= args.batch_size <= 1000:
        parser.error("Require positive retention days and batch size 1 through 1000")
    try:
        url = make_url(os.environ["SESSION_RETENTION_DATABASE_URL"])
        if (url.drivername != "postgresql+psycopg" or url.username != ROLE
                or not args.database or url.database != args.database or url.query):
            raise ValueError("Invalid maintenance connection")
        engine = create_engine(url, poolclass=NullPool, hide_parameters=True, connect_args={
            "connect_timeout": 5, "options": "-c search_path=pg_catalog -c statement_timeout=15000",
        })
        try:
            with engine.begin() as conn:
                if not args.execute:
                    conn.execute(text("SET TRANSACTION READ ONLY"))
                _verify_target(conn, args.database)
                summary = _batch(conn.execution_options(schema_translate_map={None: "public"}),
                                 retention_days=args.retention_days, batch_size=args.batch_size,
                                 execute=args.execute)
        finally:
            engine.dispose()
    except Exception:
        parser.exit(1, "Session retention failed. Verify target, permissions and transaction outcome.\n")
    print(json.dumps({"operation": "session_credential_retention", **summary}))


if __name__ == "__main__":
    main()
