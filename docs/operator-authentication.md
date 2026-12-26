# Operator authentication and database roles

## Status

WorkOS AuthKit is the approved human identity provider. The repository implements
a server-side authorization-code callback with PKCE, single-use Redis
state, JWT signature/issuer/audience/client binding checks, cached JWKS retrieval,
encrypted PostgreSQL token storage, opaque browser cookies, refresh-token rotation,
CSRF/exact-origin checks, and local logout invalidation. `OPERATOR_AUTH_ENABLED`
defaults to false for local development. The production API lifespan rejects a
disabled setting. The callback now applies a conservative allowlist to the
WorkOS code-exchange `authentication_method`, rejects impersonator metadata, and
stores the accepted method and policy version in each local session. This is a
method filter, not independent proof that MFA completed. AuthKit has no built-in
session-bound MFA claim. Production Settings and API startup remain blocked until
the provider configuration and staging contract are verified. No valid WorkOS
credentials or external account were used; live login remains unverified.

WorkOS authenticates a human. SentinelX's `(issuer, subject)` identity, active
tenant membership, and explicit role grants remain authoritative. `org_id`, WorkOS
organization membership, and provider role claims are not SentinelX grants.
Provisioning remains a trusted `python -m src.operators.cli` operation using
`OPERATOR_PROVISIONING_DATABASE_URL`; that URL is not injected into API or worker
containers.

## Deployment boundary

Set `APP_ENV` explicitly for every process, including Alembic. Accepted names
are `dev`, `development`, `staging`, `prod` and `production` (case-insensitive).
Only isolated development may use HTTP. Staging API startup requires an HTTPS
`PUBLIC_BASE_URL` even with operator login off. Use HTTPS origins, frontend and
callback URLs. The trusted ingress must enforce TLS, reject direct external
backend access and scrub callback query strings, authorization headers and cookies
from access logs and traces. The container disables Uvicorn access logs. The
application derives cookie security from the configured public origin, never
from caller-supplied forwarding headers. Validate actual ingress behavior separately.

Keep the production block at API startup because this service mounts the operator
routes alongside ingestion. Offline migration tools and workers do not serve
operator routes and do not need WorkOS credentials. The production settings
guard independently rejects enabling login. No MFA claim is assumed.

## Conservative M5 method filter

SentinelX accepts only the documented code-exchange values `Password`, `Passkey`,
`AppleOAuth`, `BitbucketOAuth`, `GitHubOAuth`, `GitLabOAuth`, `GoogleOAuth`,
`IntuitOAuth`, `LinkedInOAuth`, `MicrosoftOAuth`, `SalesforceOAuth`, `SlackOAuth`,
`VercelMarketplaceOAuth`, `VercelOAuth`, and `XeroOAuth`. It rejects missing,
malformed, unknown, SSO, cross-app, external, Magic Auth, impersonation, and
migrated-session values, and rejects a non-null `impersonator` response field.
The provider response method identifies the sign-in method; it is not an MFA
claim and is not used as independent proof of a second factor.
The current `provider=authkit` authorization URL lets WorkOS route eligible users
to SSO, and no documented per-request option disables that routing. The callback
allowlist is therefore authoritative: an SSO response cannot create a SentinelX
session even if WorkOS routes the user through SSO.

The WorkOS API documents no `EmailCode` exchange enum. Its authentication enum
includes `MagicAuth`, and WorkOS describes Magic Auth as a one-time email code.
Although WorkOS Required MFA documentation says email-code sign-ins are covered,
the exact mapping between that wording and the code-exchange value has not been
verified for this Hosted AuthKit integration. SentinelX therefore rejects
`MagicAuth`; Email Code is not currently supported by this conservative allowlist.
Do not add that method until the policy owner and WorkOS staging evidence resolve
the mapping.

WorkOS documents that environment-wide Required MFA enforces TOTP for password,
email-code, and social OAuth sign-ins, and that a user-verified passkey satisfies
the requirement. The setting does not cover SSO. These are provider guarantees
conditional on the actual WorkOS environment configuration; SentinelX cannot
verify the Dashboard setting from the access token. The allowlist itself does not
prove MFA completion. See [WorkOS MFA](https://workos.com/docs/authkit/mfa),
[code authentication response](https://workos.com/docs/reference/authkit/authentication/code),
and [passkey MFA behavior](https://workos.com/docs/authkit/passkeys/passkey-configuration/multi-factor-auth).

New sessions store `authentication_method` and `auth_policy_version` only after
callback validation. The additive migration leaves both columns NULL for existing
sessions; those sessions are rejected and locally revoked before token refresh.
Refresh preserves the original values and cannot upgrade a legacy session. Drain
all old API instances before enabling authentication so an older process cannot
continue accepting pre-policy sessions.

## Database credentials and Compose

Alembic now requires `MIGRATION_DATABASE_URL` and has no fallback to an application URL.
Compose passes that variable only to `migrate`. The API receives `API_DATABASE_URL`
as `sentinelx_api`; workers receive `DATABASE_URL` as `sentinelx_runtime`. Only the
API role has session access among the application roles, with column-scoped updates and no delete. The provisioning URL is kept out of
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
refresh the set on a key miss. Before exchange, one Redis script replaces
the state value with a spent marker while retaining the original expiry and
assigning a short processing lease. Session creation requires the same live
lease and spent marker. Concurrent callbacks and retries after lease expiry
cannot recover the verifier. A timeout, lost lease or ambiguous exchange requires
a fresh login. Transport failures, HTTP 408, 429 and 5xx produce a generic 503.
Permanent authentication rejection produces 401. Invalid or spent state produces
400. Restart at the login endpoint instead of replaying a callback. Do not retry the authorization code. After restoring Redis from
backup, invalidate outstanding login state before accepting callbacks.
PKCE S256 is enabled. AuthKit's session
access-token contract does not guarantee a nonce claim, so nonce is checked when
provided rather than treated as the sole callback binding.

The implementation stores encrypted provider access and refresh tokens in a
server-side session row and gives the browser only a random opaque cookie. Session
rows and provisioned identities are checked under short database transactions;
JWT/JWKS validation and WorkOS refresh calls happen after those transactions close.
A Redis per-session lease serializes refresh, and a final short transaction locks
the session and rechecks identity/session state before saving rotated tokens. The
lease expires if a process crashes. Provider requests have bounded timeouts, do not
retry refresh automatically, and API errors are generic. Stored tokens qualify for
refresh only after signature, issuer, audience, timestamps, required claims and
the stored issuer, subject and provider session binding pass. A stale failure
can invalidate only its original encrypted token pair. Invalid stored credentials revoke the session. Provider
transport failures and initial JWKS outages return 503. If WorkOS already rotated
the tokens before a JWKS outage, the encrypted replacements are retained for
validation on the next request. This grants no access until validation and
session binding succeed. A timeout after provider rotation can require login
again. Logout checks Origin and CSRF against the locked local session and commits
revocation before contacting WorkOS, without requiring a refresh.
Unsafe session requests check Origin and CSRF before any identity invalidation,
token use or activity update. Safe session reads check Origin when supplied.
The login redirect and callback use browser-bound state and PKCE instead.

## Durable provider logout

On explicit logout the API atomically marks the local row revoked and destroys
both ciphertexts. Only revoked rows use tombstones. The access slot contains
`revoked` and the refresh slot contains `revoke:v1:<due-or-lease-epoch>:<attempts>`.
The existing provider session ID is sufficient. No token is stored in retry
state. Other local invalidations do not initiate provider logout.

An immediate attempt and a background task in each authentication-enabled API
process share the same claim logic. A short PostgreSQL transaction locks one
due row with SKIP LOCKED and commits a 60-second lease before network I/O.
Only the matching lease may write the result. Polling resumes after restart,
with a 15-second idle interval and at most six attempts including crash recovery.
Retries wait 30, 60, 120, 240 and 480 seconds. An uncertain result may repeat
revocation of the same provider session. Verify provider repeat-call behavior in
staging. Only confirmed success records `revocation-complete`. Alert on polling
errors, terminal failure logs and counts of revoked rows with
`revocation-failed`. Review failed sessions through restricted provider tooling.
Never reactivate local rows. Historical logouts without markers cannot be
reconstructed. No migration or new worker privileges are required.

## Session encryption rotation

`WORKOS_COOKIE_PASSWORD` is the active high-entropy secret (at least 32 random
characters). `WORKOS_PREVIOUS_COOKIE_PASSWORD` is an optional distinct read key.
New writes use `v1.<derived-key-id>.<Fernet-token>`. Unknown versions, unknown
or missing IDs and failed decryption invalidate access. Original untagged Fernet
tokens use the original derivation and can be read with either configured key.

First deploy compatible readers everywhere with the original active key.
Introduce the new secret as the secondary key on every replica before swapping
active and secondary. Keep the old secret available until the last old writer
has stopped and the longest absolute session lifetime has passed. New logins
and refreshes write the active format. Remove the old key and verify rejection.
Do not roll back to single-key readers with active tagged sessions or undrained
logout jobs. For compromise, suspend access, retire the exposed secret without
a grace period, invalidate affected local and provider sessions, investigate
exposure and require fresh login. Keep keys out of logs, browsers and workers.

Browser cookie policy: `HttpOnly`, `Secure` in HTTPS deployments, host-only,
`SameSite=Lax`, with explicit idle and absolute expiration. Use CSRF tokens and
exact Origin validation for unsafe methods; SameSite alone is insufficient.
Cookie CORS uses only exact configured origins, enables credentials only with those
origins, and rejects wildcard origins. Unsafe cookie-authenticated requests require
an exact allowed `Origin`, a CSRF header, and a matching CSRF cookie/session hash.
Demo Mode remains isolated from API Mode.

## Variables and unresolved deployment decisions

Required to enable a staging integration: `WORKOS_API_KEY` (server-only, for provider session revocation), `WORKOS_CLIENT_ID`,
`WORKOS_REDIRECT_URI`, `WORKOS_COOKIE_PASSWORD` (at least 32 random characters or
stronger managed key), `OPERATOR_AUTH_ISSUER`, `OPERATOR_AUTH_JWKS_URL`,
`OPERATOR_AUTH_ALLOWED_ALGORITHMS`, `PUBLIC_BASE_URL`, `OPERATOR_FRONTEND_URL`,
`ALLOWED_ORIGINS`, `API_DATABASE_URL`,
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

Production login remains blocked until MFA assurance is implemented and
verified, the actual WorkOS staging flow passes, and the following are reviewed:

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

## Manual operator-session credential retention

No retention period is approved. Product, Security and Operations must approve
the threshold, audit retention, legal holds, backup handling and recovery plan
before execution. No scheduler runs this command. It erases credentials in place
and never deletes a row. Session metadata, timestamps, membership and role audit
events remain intact. This does not erase ciphertext from backups or WAL.

The database clock determines the inclusive cutoff in whole days. A local
revocation uses its revocation time, even after absolute expiry. Otherwise
only absolute expiry qualifies. Idle timeout alone is insufficient. Only known
legacy Fernet and versioned refresh ciphertext shapes qualify. Pending or
leased provider revocations, failed or completed revocation markers, unknown
formats and cleared records are excluded. Review unknown formats separately.
Successful erasure replaces both token values with `retention-cleared`.

Provision a short-lived standalone maintenance login `sentinelx_session_retention`
only for the approved job. No role or grants are installed automatically. Use
LOGIN, NOINHERIT, no memberships, ownership, elevated attributes, database
CREATE/TEMP, schema CREATE or grant options. Require CONNECT on the approved
database, USAGE on public and only these public.operator_sessions column rights:

- SELECT on session_id, expires_at, revoked_at and refresh_token_encrypted.
- UPDATE on access_token_encrypted and refresh_token_encrypted.

The job checks the connected database, login and current role, role safety,
table ownership and session privileges. The credential can read encrypted
refresh data and change token columns outside the job if misused. Isolate it
from encryption keys, restrict it to a trusted runner, verify other ACLs
independently and retire it immediately after the run. Do not distribute it
through Compose or use a migration or application credential.

Set `APP_ENV` explicitly in a clean maintenance environment. Disable producer
authentication for this non-serving process. Inject `SESSION_RETENTION_DATABASE_URL`
as a secret using the postgresql+psycopg driver with no query overrides. Verify
the target host and TLS independently. Supply the approved database name and
retention days through the following shell variables. Preview one bounded batch:

```sh
python -m src.operators.session_retention --database "$TARGET_DATABASE" --retention-days "$APPROVED_DAYS"
```

Only after approval, append `--execute` to erase that batch. This action is
irreversible in the live rows. The default batch limit is 100, configurable
with `--batch-size` from 1 to 1000. Preview runs read-only. Execution locks
eligible rows with SKIP LOCKED and rechecks eligibility in the same statement.
Counts can differ under contention. Repeat the preview after concurrent jobs
finish. Capture the aggregate JSON result in the controlled job audit log
with operator identity and change reference from the runner. Never log the
connection string or row contents. A failed command requires review of the
transaction outcome before repeating the preview.
