# Operator authentication and database roles

## Status

WorkOS AuthKit is the approved human identity provider. The repository implements
a server-side authorization-code callback with PKCE, reservable one-time Redis
state, JWT signature/issuer/audience/client binding checks, cached JWKS retrieval,
encrypted PostgreSQL token storage, opaque browser cookies, refresh-token rotation,
CSRF/exact-origin checks, and local logout invalidation. `OPERATOR_AUTH_ENABLED`
defaults to false for local development. The production API lifespan rejects a
disabled setting. Production Settings also fail closed when enabled because the
current AuthKit token contract does not provide a trusted, agreed MFA assurance
claim. This is an intentional production blocker, not an MFA implementation.
No valid WorkOS credentials or external account were used; live login remains
unverified.

WorkOS authenticates a human. SentinelX's `(issuer, subject)` identity, active
tenant membership, and explicit role grants remain authoritative. `org_id`, WorkOS
organization membership, and provider role claims are not SentinelX grants.
Provisioning remains a trusted `python -m src.operators.cli` operation using
`OPERATOR_PROVISIONING_DATABASE_URL`; that URL is not injected into API or worker
containers.

## Database credentials and Compose

Alembic now requires `MIGRATION_DATABASE_URL` and has no fallback to an application URL.
Compose passes that variable only to `migrate`. The API receives `API_DATABASE_URL`
as `sentinelx_api`; workers receive `DATABASE_URL` as `sentinelx_runtime`. Only the
API role has operator-session access, with column-scoped updates and no delete. The provisioning URL is kept out of
Compose application services. The default Postgres container account is only a
development bootstrap account and must not be used by API or workers.

Role creation and grants require deployment-specific database administration.
The repository supplies no credentials. Follow the guarded, explicit procedure
in [PostgreSQL role provisioning](database-role-provisioning.md): provide the
exact target database name to the psql scripts; set role passwords using the
hidden psql prompt or approved secret manager; run migrations as the migrator;
then apply the reviewed API, runtime, and provisioning grants. Existing schema
ownership transfer is a separate fixed allowlist procedure and is never run
automatically. Do not use database-wide ownership reassignment.

For isolated tests, use a disposable database and test-only roles. Never run
role/bootstrap SQL against an application, staging, or production database. The
integration suite may skip role/RLS checks if `TEST_DATABASE_URL` is absent;
static grant tests do not prove live PostgreSQL isolation.

`set_config(..., true)` in `src/operators/access.py` is transaction-local, and
request authorization and tenant queries must remain within the same SQLAlchemy
transaction. RLS remains FORCE-enabled on operator membership and incident tables.
The runtime role is checked for superuser, `BYPASSRLS`, and protected-table owner
status before authorization. Domain read endpoints still need explicit tenant
predicates even if future migrations add RLS to their tables.

## WorkOS staging configuration

Configuration is environment-only; `.env.example` contains placeholders. Never
use `VITE_*` variables for secrets. The server-side WorkOS API key (used only for
session revocation), session-encryption key, database URLs, and provider refresh
token must not reach a browser, image, response, or log. Authorization-code and
refresh requests use the documented AuthKit `client_id` plus PKCE verifier and do
not send the API key as a `client_secret`.

The current target is WorkOS **staging/test only**. Configure an isolated staging
application and exact callback URL in its dashboard. AuthKit session access tokens
are validated against the configured JWKS and issuer, with required `sub`, `sid`,
`client_id`, `exp`, and `iat`; `client_id` is compared to the configured application.
`OPERATOR_AUTH_AUDIENCE` is required and exact; `aud` is a required JWT claim.
Algorithms are allowlisted. JWKS is cached for five minutes and PyJWKClient may
refresh the set on a key miss. Login state is protected by a short Redis processing
lease. A transient WorkOS/JWKS/database failure releases the lease while retaining
the state until its five-minute TTL; successful or terminal callback processing
consumes state and the lease atomically. PKCE S256 is enabled. AuthKit's session
access-token contract does not guarantee a nonce claim, so nonce is checked when
provided rather than treated as the sole callback binding.

The implementation stores encrypted provider access and refresh tokens in a
server-side session row and gives the browser only a random opaque cookie. Session
rows and provisioned identities are checked under short database transactions;
JWT/JWKS validation and WorkOS refresh calls happen after those transactions close.
A Redis per-session lease serializes refresh, and a final short transaction locks
the session and rechecks identity/session state before saving rotated tokens. The
lease expires if a process crashes. Provider requests have bounded timeouts, do not
retry refresh automatically, and API errors are generic. Transient failures leave
stored tokens/session state unchanged. Logout commits local revocation before a
best-effort WorkOS session revocation; local authorization stops immediately even
if WorkOS is unavailable.

Browser cookie policy: `HttpOnly`, `Secure` in HTTPS deployments, host-only,
`SameSite=Lax`, with explicit idle and absolute expiration. Use CSRF tokens and
Origin/Referer validation for unsafe methods; SameSite alone is insufficient.
Cookie CORS uses only exact configured origins, enables credentials only with those
origins, and rejects wildcard origins. Unsafe cookie-authenticated requests require
an exact allowed `Origin`, a CSRF header, and a matching CSRF cookie/session hash.
Demo Mode remains isolated from API Mode.

## Variables and unresolved deployment decisions

Required to enable a staging integration: `WORKOS_API_KEY` (server-only, for provider session revocation), `WORKOS_CLIENT_ID`,
`WORKOS_REDIRECT_URI`, `WORKOS_COOKIE_PASSWORD` (at least 32 random characters or
stronger managed key), `OPERATOR_AUTH_ISSUER`, `OPERATOR_AUTH_JWKS_URL`,
`OPERATOR_AUTH_ALLOWED_ALGORITHMS`, `PUBLIC_BASE_URL`, `ALLOWED_ORIGINS`,
`MIGRATION_DATABASE_URL`, runtime `DATABASE_URL`, and a separately provisioned
`OPERATOR_PROVISIONING_DATABASE_URL` for the trusted CLI. `OPERATOR_AUTH_AUDIENCE`
is mandatory and must exactly match the provider's `aud` claim. Session
idle/absolute TTLs are configurable but their production values are not approved.
`OPERATOR_AUTH_ENABLED` defaults false in development. Production API startup
requires it to be true, but enabled production WorkOS settings currently fail
until a trusted MFA assurance contract is agreed and implemented.

Still requiring operator approval/configuration: actual WorkOS staging credentials
and exact issuer/JWKS values; staging callback and sign-out URLs; HTTPS termination
and allowed origins; secret manager and rotation process; session lifetime; MFA
policy (AuthKit does not provide a default MFA-completed claim); role bootstrap and
grants on the chosen database/schema; whether provisioning uses a distinct limited
role or a controlled elevated administrative role; and whether SSO, SCIM/Directory
Sync, or custom domains are needed. Those separately billed features are not enabled
by this repository.

## Production activation checklist

Production login remains unavailable until all of the following are reviewed:

1. Production AuthKit environment, issuer, client binding, callback, logout URI,
   MFA policy, and rate limits are explicitly configured.
2. Secret storage, key rotation, HTTPS, cookie, CORS, and CSRF behavior are tested.
3. Migration, runtime, and provisioning roles are separately provisioned; runtime
   has no DDL, ownership, superuser, or `BYPASSRLS` access.
4. PostgreSQL tests prove runtime role checks, RLS isolation, no transaction-local
   context leakage, and migration execution with the migration role.
5. Identity, session, CSRF, tenant, role-revocation, and provider-outage tests pass.
6. An authorized operator is provisioned using the trusted CLI, and the complete
   read API path is verified against isolated tenant data.

Expired and revoked session rows are retained because `sentinelx_api` has no
DELETE privilege on `operator_sessions`. No automatic cleanup runs. Product and
Operations must approve retention, archive, and restore requirements first. A
future cleanup must be an explicit DBA-controlled, database-name-guarded process
that backs up the selected rows, deletes only rows beyond the approved retention
window, and verifies affected counts; do not grant runtime/API DELETE to implement
cleanup.
