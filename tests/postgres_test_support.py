"""Safety checks and schema-scoped connections for PostgreSQL integration tests."""

from sqlalchemy.engine import URL, make_url


def validate_test_database_url(
    test_database_url: str | None,
    application_database_url: str,
    *,
    allow_nondisposable: bool = False,
    required_database: str | None = None,
) -> URL:
    if not test_database_url:
        raise ValueError("Set TEST_DATABASE_URL to a dedicated disposable PostgreSQL database")

    test_url = make_url(test_database_url)
    app_url = make_url(application_database_url)
    if not test_url.drivername.startswith("postgresql"):
        raise ValueError("TEST_DATABASE_URL must use PostgreSQL")
    if test_url.drivername == "postgresql":
        # psycopg v3 is the declared driver; the unqualified SQLAlchemy URL would
        # otherwise select psycopg2, which is not installed by this project.
        test_url = test_url.set(drivername="postgresql+psycopg")

    if required_database is not None and test_url.database == app_url.database:
        raise ValueError(
            "TEST_DATABASE_URL points to the application's configured database; "
            "destructive tests require a separate approved database"
        )
    if required_database is not None and test_url.database != required_database:
        raise ValueError(f"TEST_DATABASE_URL must target the explicitly approved database '{required_database}'")

    if not allow_nondisposable:
        # Database names are compared regardless of hostname aliases (for example,
        # `postgres` vs `localhost`) so a URL cannot evade the guard by changing host.
        same_database = test_url.database == app_url.database
        if same_database:
            raise ValueError(
                "TEST_DATABASE_URL points to the application's configured database; "
                "use a separate test database or explicitly set ALLOW_NONDISPOSABLE_TEST_DATABASE=1"
            )
        test_database = (test_url.database or "").lower()
        if "test" not in test_database and "disposable" not in test_database:
            raise ValueError(
                "TEST_DATABASE_URL database name must include 'test' or 'disposable'; "
                "set ALLOW_NONDISPOSABLE_TEST_DATABASE=1 only for an explicitly disposable target"
            )
    return test_url


def install_test_search_path(engine, schema: str) -> None:
    """Set transaction-local search_path for every SQLAlchemy transaction."""
    # Schema names are generated from a fixed prefix and uuid hex, then quoted again
    # for SQL identifier safety. The transaction hook runs before ORM or raw SQL.
    quoted_schema = '"' + schema.replace('"', '""') + '"'

    from sqlalchemy import event

    @event.listens_for(engine, "begin")
    def set_transaction_search_path(connection):
        # SET LOCAL is automatically undone by commit/rollback. Reapplying on every
        # transaction also protects operations after a failed transaction rollback.
        connection.exec_driver_sql(f"SET LOCAL search_path TO {quoted_schema}")
