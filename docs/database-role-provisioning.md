# PostgreSQL role provisioning and ownership

## Scope and current topology

Alembic uses `MIGRATION_DATABASE_URL`. The API uses `API_DATABASE_URL`, which
must authenticate as `sentinelx_api`; workers use `DATABASE_URL`, which must
authenticate as `sentinelx_runtime`. Trusted operator CLIs use separate
URLs and roles: `OPERATOR_PROVISIONING_DATABASE_URL` for
`sentinelx_provisioner`, `CREDENTIAL_ISSUER_DATABASE_URL` for
`sentinelx_credential_issuer`, `POLICY_ADMIN_DATABASE_URL` for
`sentinelx_policy_admin`, and `RISK_ADMIN_DATABASE_URL` for
`sentinelx_risk_admin`. Each trusted CLI requires its corresponding URL and
checks the PostgreSQL username; none falls back to `DATABASE_URL`. API producer
authentication and credential issue or rotation require
`PRODUCER_CREDENTIAL_PEPPER`; worker processes neither receive nor require it.
Compose passes the pepper only to API. Administrative database URLs are not
passed to API or long-running workers.

The role scripts target the current `public` application schema. Confirm that it
contains only SentinelX objects before granting or transitioning ownership. The
database name is an operator-supplied psql variable and must match the database
in the connection URL. The scripts use psql's identifier quoting (`:"database_name"`)
for the `GRANT CONNECT` identifier and a value-quoted comparison for the guard.
Connecting to a nonexistent database fails before the script; a name/connection
mismatch exits before any role or grant change. No script creates a database or
chooses one implicitly.

## Fresh local or test database

Create the database separately as a trusted local PostgreSQL administrator. For
integration tests, use only an explicitly disposable database such as
`sentinelx_test`; do not point these commands at application, staging, or managed
database URLs. The role script never changes object ownership in an existing
schema.

1. Set `POSTGRES_ADMIN_DATABASE_URL` to a trusted administrator connection whose
   database component is the selected database. Set `DATABASE_NAME` to that
   exact database name. The bootstrap operator must be a superuser or have the
   required role/ACL authority. For a non-superuser with `public` CREATE, its
   existing global and `public` default ACLs must not grant access to application
   roles or grant PUBLIC privileges beyond ordinary non-grantable routine
   `EXECUTE`. This includes reviewing implicit PUBLIC type USAGE. Resolve unsafe
   defaults explicitly before retrying. Bootstrap normalizes only migrator
   defaults and preserves defaults of other creators.
   Do not put passwords in shell history or a checked-in file.
2. For a fresh database, run the read-only object/schema/name scope check,
   creator-ACL check, and ownership check before bootstrap changes. Existing
   installations with legacy-owned objects must first follow the explicit
   ownership-transition sequence below. There is no automatic legacy-owner
   exception: an unrelated role cannot qualify by owning an allowlisted object.
   The scope check itself accepts legacy ownership and only validates supported
   schemas and object names. Then create the seven non-superuser, `NOBYPASSRLS`,
   `NOINHERIT` login roles and schema grants:

   ```sh
   psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
     -v ON_ERROR_STOP=1 -f scripts/postgres-create-roles.sql
   ```

3. Set each role's password interactively from a trusted psql session using
   `\password` for each role, or use the approved secret-management workflow.
   The bootstrap SQL intentionally creates roles without passwords.
4. Set separate URLs: `MIGRATION_DATABASE_URL` for the migrator,
   `API_DATABASE_URL` for FastAPI, `DATABASE_URL` for workers,
   `OPERATOR_PROVISIONING_DATABASE_URL` for
   operator provisioning, `CREDENTIAL_ISSUER_DATABASE_URL` for credential
   operations, and `POLICY_ADMIN_DATABASE_URL` / `RISK_ADMIN_DATABASE_URL` for
   their respective trusted CLIs. Each CLI has no runtime-role fallback. Do not
   pass migration or administrative URLs to API/workers.
5. Run Alembic with the migration URL. The migration engine validates that the
   URL is PostgreSQL and its username is exactly `sentinelx_migrator` before it
   opens an engine. Offline SQL generation also requires and validates this URL
   before migration code executes, though it opens no database connection. The
   same identity check runs for programmatically injected Alembic connections
   before migration code executes; there is no runtime or administrator URL
   fallback.

   ```sh
   MIGRATION_DATABASE_URL="$MIGRATION_DATABASE_URL" .venv/bin/alembic upgrade head
   ```

6. After all migrations complete, apply API, runtime, and administrative grants from a
   trusted administrator session connected to the same database:

   ```sh
   psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
     -v ON_ERROR_STOP=1 -f scripts/postgres-grant-runtime.sql
   psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
     -v ON_ERROR_STOP=1 -f scripts/postgres-grant-api.sql
   psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
     -v ON_ERROR_STOP=1 -f scripts/postgres-grant-provisioning.sql
   psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
     -v ON_ERROR_STOP=1 -f scripts/postgres-grant-credential-issuer.sql
   psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
     -v ON_ERROR_STOP=1 -f scripts/postgres-grant-policy-admin.sql
   psql --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
     -v ON_ERROR_STOP=1 -f scripts/postgres-grant-risk-admin.sql
   ```

### `make run` local bootstrap

`make run` does not create database roles or infer safety from a connection
credential. On a fresh local checkout:

1. Copy `.env.example` to the ignored `.env`, set a unique local-only
   `POSTGRES_PASSWORD`, replace each role URL password with that role's
   separately assigned local secret, and set a unique 256-bit
   `PRODUCER_CREDENTIAL_PEPPER`. Run `chmod 600 .env`; never commit it.
2. Set `POSTGRES_ADMIN_DATABASE_URL` to the local Compose administrator URL and
   `DATABASE_NAME=sentinelx`. Configure `API_DATABASE_URL` for
   `sentinelx_api`; keep migration, worker runtime, operator-provisioning,
   and credential-issuer URLs assigned to their named roles. The
   preflight checks role names and rejects template values without displaying
   credential values.
3. Start only PostgreSQL with `docker compose up -d postgres`. Published
   PostgreSQL and Redis ports bind to `127.0.0.1` by default.
4. Run `scripts/postgres-create-roles.sql` with the admin connection and exact
   `database_name`, set each role password interactively with psql's `\password`
   command, then configure the corresponding role URLs in `.env`.
5. Run Alembic with the migrator URL, then apply all six grant scripts using
   the trusted administrator connection: `postgres-grant-runtime.sql`,
   `postgres-grant-api.sql`, `postgres-grant-provisioning.sql`,
   `postgres-grant-credential-issuer.sql`, `postgres-grant-policy-admin.sql`,
   and `postgres-grant-risk-admin.sql`. Use the atomic `psql --single-transaction`
   invocations listed above for every script.
6. Run `make run`. It executes `scripts/check_local_setup.py` before Compose and
   reports missing prerequisites without printing credentials. The Compose
   migration service applies any pending Alembic revisions before the API and
   workers start; API startup verifies `sentinelx_api`, and each worker verifies
   `sentinelx_runtime`.

The bootstrap administrator credential is not passed to API or worker services.
The local `ALLOW_UNSAFE_RUNTIME_ROLE_FOR_LOCAL_DEVELOPMENT` opt-out is only for
explicitly isolated tests/demos and must remain false for `make run`.

The PostgreSQL image's `POSTGRES_USER` and `POSTGRES_PASSWORD` initialize only a
new data directory. They do not change a database already present in the Compose
volume. For an existing local volume, retain it and use its current trusted
administrator URL/user as `POSTGRES_ADMIN_DATABASE_URL` and `POSTGRES_ADMIN_USER`,
then follow the reviewed ownership-transition procedure if objects have a legacy
owner. Do not delete or recreate the volume to apply changed bootstrap settings.

7. Start API/workers only after their API and runtime grants are applied.
   Repeat both grant reviews whenever a migration adds a table, write path, or sequence. New
   migrator-owned tables receive no automatic runtime privileges; review their
   callers and add explicit grants. Write privileges and sequence `USAGE` are
   deliberately explicit. New sequences do not receive blanket default access.

Each post-migration API/runtime/admin grant script runs the read-only ownership
and role-membership assertions before changing ACLs, then includes
`postgres-normalize-application-acls.sql`. The normalizer clears the target
application role's existing table/partition/view, column, sequence, function and
procedure ACLs in `public`, clears `PUBLIC` ACLs on objects in that application
schema, rebuilds target database/schema ACLs as `CONNECT` and `USAGE` (removing
stale grant options), and resets the migrator's global and `public` default
table/sequence/routine ACLs for that role and `PUBLIC`. The script then applies
only its reviewed explicit allowlist.
Bootstrap also removes `PUBLIC` schema `CREATE` and database `CREATE/TEMP` and
normalizes migrator defaults for all application roles. It preserves `CONNECT`,
schema `USAGE`, migrator ownership, and grants belonging to unrelated roles.

The grant scripts require an explicit transaction. Use `psql --single-transaction`
and `ON_ERROR_STOP` as shown above. A savepoint guard rejects standalone
autocommit execution. To apply all six allowlists atomically, pass all six
`-f` arguments to the same `psql --single-transaction` invocation. A failed
postcondition rolls back the entire invocation. Reapply all six scripts after
reviewing a migration that changes the ACL inventory.

Normalization is intended for a dedicated SentinelX database with only the
reviewed objects in `public`. The scope-only guard rejects additional user
schemas, unrecognized public relations, routines and standalone types. A
separate post-transition ownership check requires the approved relations and
protected trigger functions to belong to `sentinelx_migrator`. Scope validation
accepts legacy owners and performs no ownership changes. The creator check
rejects unsupported non-superuser creation paths. The trusted database
administrator and PostgreSQL superusers remain inherently privileged. Review
`postgres-assert-supported-acl-scope.sql` when adding objects.
`postgres-assert-supported-ownership.sql` checks ownership only. Complete integrity
guarantees also require `postgres-assert-migrator-integrity-ownership.sql`. Ownership
transitions remain explicit and are never performed by the grant scripts.

The exact table, column and sequence allowlists are recorded in
`postgres-expected-application-acls.sql` and checked against the six grant
scripts by static tests. Schema USAGE and database CONNECT are checked
separately. Each script checks its target role's effective privileges and grant
options, including PUBLIC paths, and checks migrator defaults for tables,
sequences, routines, types and schemas. The scripts preserve other creators'
default ACLs and do not use CASCADE. The read-only verifier inventories all
creators' explicit defaults and effective privileges.

The opt-in PostgreSQL tests require `psql` and
`TEST_ACL_TRANSITION_DATABASE_URL` pointing directly to a local, disposable
`sentinelx_test` with the complete migrated public schema and roles. The test
runs transitions inside transactions and rolls them back. A loopback address
can still be a tunnel, so independently verify the target identity before use.
Static tests and skipped integration tests do not establish live ACL behavior.

## Trusted policy and risk administration

Policy lifecycle writes are available only through the trusted local command
module. Draft JSON must satisfy the registered deterministic rule schema; the
registry continues to enforce ownership, version sequencing, approval metadata,
and activation/retirement transitions inside one transaction per command:

```sh
python -m src.policies.admin_cli create-draft \
  --tenant-id TENANT --owner-id OWNER --draft-json policy-draft.json
python -m src.policies.admin_cli activate \
  --tenant-id TENANT --policy-id POLICY --version VERSION \
  --approved-by REVIEWER --approval-reference CHANGE-ID \
  --approved-at 2026-12-16T10:00:00Z
python -m src.policies.admin_cli retire \
  --tenant-id TENANT --policy-id POLICY --version VERSION
```

Risk-model registration and lifecycle events use a separate trusted command
module. Definitions are validated before insertion, and approvals/revocations
append audit events rather than updating prior approval history:

```sh
python -m src.risk.admin_cli register-version \
  --scope platform --scope-id platform --model-id MODEL --model-version VERSION \
  --scoring-contract-version CONTRACT_VERSION --definition-json model.json
python -m src.risk.admin_cli approve \
  --scope platform --scope-id platform --model-id MODEL --model-version VERSION \
  --actor-id REVIEWER --approval-reference CHANGE-ID
python -m src.risk.admin_cli revoke \
  --scope platform --scope-id platform --model-id MODEL --model-version VERSION \
  --actor-id REVIEWER --approval-reference CHANGE-ID
```

The policy CLI requires `POLICY_ADMIN_DATABASE_URL`; the risk CLI requires
`RISK_ADMIN_DATABASE_URL`. They are read only when the corresponding CLI runs,
are validated for the exact expected role name, and are not included in the API
or worker Compose environments. These commands are not public API endpoints.
Task 012 policy setup also uses the dedicated policy-admin connection; its
short-lived isolated demo runner is separate from long-running workers.
The policy grant script first revokes table-level and previous lifecycle-column
UPDATE grants, then grants UPDATE only on `status`, `approved_by`, `approved_at`,
`approval_reference`, `effective_at`, and `updated_at`. Those columns cover
activation and retirement while keeping definition columns insert-only; reruns
also remove a prior broad table-level UPDATE grant.

## Role and privilege matrix

| Role | Intended use | Database/schema | Table access |
| --- | --- | --- | --- |
| `sentinelx_migrator` | Alembic only | `CONNECT`; `USAGE, CREATE` on `public`; owns objects it creates | DDL and data migration access as object owner; no superuser or `BYPASSRLS` |
| `sentinelx_runtime` | Four workers and trusted replay | `CONNECT`; `USAGE` on `public`; no `CREATE` | Worker processing and replay persistence only. No ingestion inserts, incident access, operator access or administrative writes |
| `sentinelx_api` | FastAPI process | `CONNECT`; `USAGE` on `public`; no `CREATE` | API event/fact and incident operations; session `SELECT/INSERT` and column-scoped `UPDATE`; no session `DELETE` or admin writes |
| `sentinelx_provisioner` | Trusted operator CLI | `CONNECT`; `USAGE` on `public`; no `CREATE` | Identity `SELECT/INSERT`; membership and role-grant `SELECT/INSERT/UPDATE`; access-event `INSERT`; two ID sequences `USAGE` |
| `sentinelx_credential_issuer` | Trusted credential CLI | `CONNECT`; `USAGE` on `public`; no `CREATE` | Credential `SELECT/INSERT/UPDATE`; no sequence privileges |
| `sentinelx_policy_admin` | Trusted policy administration | `CONNECT`; `USAGE` on `public`; no `CREATE` | Policy identity `SELECT/INSERT`; policy version `SELECT/INSERT` plus lifecycle-column `UPDATE`; no definition-column update or `DELETE` |
| `sentinelx_risk_admin` | Trusted risk-model administration | `CONNECT`; `USAGE` on `public`; no `CREATE` | Model and approval-event `SELECT/INSERT`; approval sequence `USAGE`; append-only history |

All seven roles are created `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
NOREPLICATION NOBYPASSRLS`. No application role is granted membership in another
role. API and worker startup plus request preflight reject superuser,
`BYPASSRLS`, any role-membership edge (including paths usable with `SET ROLE`),
and ownership of `operator_identities`, `operator_access_events`,
`tenant_operator_memberships`, `tenant_operator_role_grants`,
`incident_service_identities`, `tenant_incident_service_grants`, `incidents`,
`incident_case_links`, `incident_events`, or `operator_sessions`. The global identity registries are
included even where RLS is not enabled: their immutable/no-delete protections
must not be under runtime-owner control. RLS remains FORCE-enabled by migrations
0011/0012; no grant here disables it. RLS policies consume transaction-local
context set by trusted application code. A database credential holder can set
custom GUCs, so RLS is defense in depth and is not a replacement for application
membership and role authorization. Among application roles, only the API can access
operator sessions. Workers have no session-table privileges. The optional
[manual retention job](operator-authentication.md#manual-operator-session-credential-retention)
requires a separately controlled, short-lived column-restricted login.
The application grant scripts do not provision it.
Cookies contain only opaque random values.

Startup checks the explicit `MIGRATOR_OWNED_INTEGRITY_TABLES`,
`MIGRATOR_OWNED_INTEGRITY_SEQUENCES`, and
`MIGRATOR_OWNED_INTEGRITY_TRIGGER_FUNCTIONS` inventories. They cover policy
versions; evaluation, fact, replay, finding, risk, operator, service-authorization,
and incident history; the serial sequences attached to those protected tables;
and the exact trigger functions plus expected relation attachments created by
migrations 0003–0013. These are separate from the runtime authorization inventory:
ordinary application roles must not own integrity objects that would let them
alter trigger enforcement. The verifier reports protected relation, sequence,
trigger-function and trigger attachment ownership, including whether any of the
API, worker, issuer, admin, or provisioner roles owns them. Bootstrap rejects
existing supported objects owned by anyone other than `sentinelx_migrator`.
Legacy installations require the explicit transition first. Every
post-migration grant script requires the listed
integrity objects and their expected triggers to be owned by
`sentinelx_migrator` before changing ACLs. The separate scope check rejects
unrelated public functions regardless of their owner. Keep the
inventories and explicit transition allowlist in sync with future integrity
migrations.

The psql bootstrap, grant, ownership-check, verifier, and ownership-transition
scripts enable `ON_ERROR_STOP` internally. Their assertion failures therefore
stop direct execution and execution through `\\ir` includes without relying on
the caller to pass a psql command-line flag. Application-role membership checks
traverse the role-membership graph in either direction; `NOINHERIT` does not
remove the ability to `SET ROLE` through a granted membership.

API grants map to source operations: event ingestion writes `voice_events`,
`conversations`, and `outbox_records`; fact ingestion writes `structured_facts`;
authenticated incident routes read and maintain incident state, links, and event
rows. Worker grants cover publisher/consumer outbox, receipt/dead-letter/evaluation
state, finding/risk projection jobs, and risk snapshots. The runtime role can
update existing outbox records but cannot insert them. It has no access to the
six API sequences for events, facts, outbox records, incidents, links and incident events.

Replay reads conversations, voice events, structured facts, producer credentials
and policy versions. It can insert replay results, fact links and finding jobs.
The only conversation write privilege is `UPDATE (updated_at)` for row locking.
Runtime cannot read `policy_identities`, operator identities, memberships, role
grants, access events, incident service identities or tenant service grants.
It retains read-only access to policy versions and risk model/approval history.
Reapply the guarded runtime script as documented above to remove legacy grants
through ACL normalization. Verify the effective permissions with
`tests/test_admin_role_postgres.py::test_runtime_effective_ingestion_incident_and_replay_privileges`
using the disposable runtime login before exercising replay with API-seeded data.

The policy administrator
creates and activates policy versions; the risk administrator registers model
definitions and appends approval/revocation events. The credential issuer alone
inserts and revokes producer credentials. The runtime grant script explicitly
revokes all privileges on `operator_sessions` from workers and revokes `DELETE`
on `finding_cases` to remove that privilege from
existing installations that applied an older grant-script version; finding
projection no longer requires it. Sequence access is `USAGE` only for inserted
integer IDs; sequence `SELECT` is not granted.

Provisioning grants were checked against migration 0011: all four relations
exist, role-grant and access-event IDs are serial integer keys, and no API/worker
Compose service receives the provisioning URL. The CLI performs tenant-context
setup and membership/role checks; database grants alone do not authorize an
operator action.

## Existing schema ownership transition

An existing schema may have tables and migration functions owned by the old
application login. Granting `CREATE` on `public` does not give the new migration
role the right to alter or drop those objects. Do not use `REASSIGN OWNED`, a
database-wide ownership sweep, or `SUPERUSER`/`BYPASSRLS` as a shortcut.

Prerequisites before a transition:

* Take and verify a database backup; schedule a maintenance window and stop all
  application/workers using the target database.
* Confirm the target is the intended database, `public` is the SentinelX schema,
  migrations are at an understood revision, and the allowlisted object inventory
  matches the actual catalog. Resolve unrelated or missing objects manually.
* Bootstrap now requires migrator ownership before it makes changes. If
  `sentinelx_migrator` does not exist, create it separately as a trusted DBA with
  these restricted attributes (leave its password unset until secret
  provisioning):

  ```sql
  CREATE ROLE sentinelx_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT NOREPLICATION NOBYPASSRLS;
  ```

  If it already exists, verify those attributes and that it has no memberships.
  Execute the transition as a trusted database administrator or an operator that
  owns every listed object and has authority to transfer ownership to the new role.
* Review `scripts/postgres-transition-ownership.sql` before execution. It changes
  only the fixed SentinelX table, sequence, and trigger-function allowlists in
  `public`; it does not scan or change arbitrary database objects. It is guarded
  by the same exact database-name check.

Before executing the transition, verify that the destination role has USAGE
and CREATE on public and that the administrator can transfer each object.
Resolve missing prerequisites through a reviewed DBA change. Run the scope
guard and the reviewed transfer together against the selected database.

~~~sh
psql -X --single-transaction "$POSTGRES_ADMIN_DATABASE_URL" -v "database_name=$DATABASE_NAME" \
  -v ON_ERROR_STOP=1 -f scripts/postgres-assert-supported-acl-scope.sql \
  -f scripts/postgres-transition-ownership.sql \
  -f scripts/postgres-assert-supported-ownership.sql
~~~

Verify the resulting owners. Separately remove any obsolete effective CREATE
paths on public, including legacy role, membership and PUBLIC paths. Only the
designated migrator and the current trusted administrator may retain CREATE
among ordinary roles. Ownership transfer alone does not remove CREATE.
Review global and public creator defaults before rerunning bootstrap.
Never use an application login as the bootstrap administrator. Use a trusted
DBA able to maintain standalone roles without membership edges.
After bootstrap, apply pending migrations as the migrator, apply all six
reviewed grant scripts and verify the resulting permissions.

The script transfers the Alembic version table, application tables, known
integer-ID sequences, and migration-installed trigger functions. Indexes,
constraints, and triggers follow table ownership. Foreign keys, RLS policies,
FORCE RLS settings, and history triggers are not dropped or weakened. Inspect
`pg_class`/`pg_proc` ownership afterward and confirm runtime still owns no
protected table. If an installation uses another schema, custom table names, or
nonstandard function signatures, do not run this script unchanged: prepare a
reviewed explicit allowlist for that installation.

## Validation boundary

Static tests assert database-name guards, role separation, grant references,
model/migration object correspondence, and Compose credential isolation. They
cannot establish PostgreSQL role attributes, actual object ownership, migration
success, or RLS behavior. Those require live tests against an isolated local
PostgreSQL instance. Never claim tenant isolation from static checks alone.
