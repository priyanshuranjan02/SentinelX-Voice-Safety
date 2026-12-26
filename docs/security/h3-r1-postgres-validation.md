# H3-R1 PostgreSQL Least-Privilege Validation

**Status:** Disposable PostgreSQL validation completed
**Validation date:** 2026-12-24
**Project branch:** `feature/sentinelx-control-center`
**Validated database:** `sentinelx_test`

## 1. Purpose and scope

This report records live validation of the H3-R1 PostgreSQL ACL
normalization, role provisioning, ownership checks, and runtime
preflight behavior.

Validation was performed against an isolated, disposable PostgreSQL
environment. It is not production validation or production approval.

## 2. Validation environment

| Item | Value |
|---|---|
| PostgreSQL server image | `postgres:16.6` |
| Database | `sentinelx_test` |
| Container | `sentinelx-h3-postgres` |
| Host endpoint | `127.0.0.1:55433` |
| Administrative test role | `sentinelx_admin` |
| Migration role | `sentinelx_migrator` |
| Runtime role | `sentinelx_runtime` |
| PostgreSQL client | `psql` 19.0 |

The PostgreSQL client and server versions differ. The server was
PostgreSQL 16.6; the macOS client was PostgreSQL 19.0.

Credentials are intentionally excluded from this report.

## 3. Bootstrap and role validation

The role bootstrap script was executed against the disposable
`sentinelx_test` database with transaction protection.

Observed results:

- Bootstrap completed successfully.
- The expected application roles were created.
- Runtime role attributes were checked.
- Runtime had no direct role-membership edges.
- Application roles had no database CREATE or TEMP privileges.
- Application roles had schema USAGE and no schema CREATE.
- Migrator retained the required public schema CREATE privilege.
- Migrator default ACLs contained only owner entries for types and
  functions; no PUBLIC or application-role default grants remained.

## 4. Grant-script validation

All six application grant scripts completed successfully:

1. `postgres-grant-api.sql`
2. `postgres-grant-runtime.sql`
3. `postgres-grant-credential-issuer.sql`
4. `postgres-grant-policy-admin.sql`
5. `postgres-grant-risk-admin.sql`
6. `postgres-grant-provisioning.sql`

Each script was executed a second time. Repeat execution completed
successfully, validating idempotency in the disposable database.

## 5. Application ACL assertions

The application ACL assertion script was run separately for each
application role. All six assertions passed:

- `sentinelx_api`
- `sentinelx_runtime`
- `sentinelx_provisioner`
- `sentinelx_credential_issuer`
- `sentinelx_policy_admin`
- `sentinelx_risk_admin`

The assertions checked expected effective privileges, role attributes,
unexpected grants, grant options, and privilege scope.

## 6. Read-only security guards

The following read-only guards completed successfully:

- `postgres-assert-supported-acl-scope.sql`
- `postgres-assert-supported-creator-acls.sql`
- `postgres-assert-supported-ownership.sql`
- `postgres-assert-migrator-integrity-ownership.sql`

The ownership checks were considered together. The supported-ownership
guard alone does not establish completeness for every listed object;
the migrator integrity ownership guard supplements it with protected
object and trigger-function checks.

## 7. PostgreSQL integration tests

The following focused integration test files were executed with
explicit disposable database connection variables:

- `tests/test_runtime_preflight_postgres.py`
- `tests/test_acl_transition_postgres.py`

Result:

| Result | Count |
|---|---:|
| Passed | 32 |
| Failed | 0 |
| Skipped | 0 |

The runtime-preflight and ACL-transition tests both executed. The ACL
tests were initially skipped because `psql` was unavailable on the
host. After installing the PostgreSQL client and making it available
on PATH, the tests were rerun and all 32 passed.

## 8. Evidence interpretation

The combined validation establishes that the tested H3-R1 role
bootstrap, grant scripts, ACL assertions, read-only guards, runtime
preflight, and ACL-transition behavior passed against the disposable
PostgreSQL environment.

This evidence does not establish that production database state has
been inspected or changed safely.

## 9. Limitations and outstanding work

- No production database was accessed or modified.
- No production credentials were used.
- This validation does not replace staging or production rollout
  approval.
- Other application PostgreSQL integration suites were not included
  in the 32-test focused result.
- Redis, WorkOS, delivery-loss recovery, and other security workstreams
  require their own validation evidence.
- Production readiness remains blocked by outstanding security and
  operational requirements, including the unresolved MFA assurance
  requirement.

## 10. Final H3-R1 validation verdict

**DISPOSABLE POSTGRESQL VALIDATION: PASS**

**PRODUCTION APPROVAL: NOT ESTABLISHED**

The result is limited to the disposable PostgreSQL 16.6 environment
and the specific scripts, assertions, guards, and integration tests
listed in this report.

## 11. H3-R2 runtime validation

**PASS — disposable PostgreSQL only**

This separate run used PostgreSQL 16.6 with `psql` 16.16, connected to
`sentinelx_test` as `sentinelx_admin` (disposable superuser).

Both runs used `tests/test_acl_transition_postgres.py`. The focused run
used the pytest filter `-k 'guard_error_stops_psql_and_rolls_back or correct_target_reaches_grant_postcondition'`.

| Test selection | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Focused H3-R2 guard tests | 10 | 0 | 0 |
| Complete ACL transition suite (8.81 seconds) | 33 | 0 | 0 |

The complete suite includes the 10 focused tests.

Guard exceptions propagated as PostgreSQL errors and stopped both direct
(`psql -f`) and nested (`\ir`) execution. Parent scripts did not continue
after a nested failure. Failed transactions rolled back the marker
schema, and ACL snapshots matched their pre-test state. With a valid
target, both invocation paths reached the grant script's ACL postcondition.

Production PostgreSQL validation and production approval remain outstanding.
