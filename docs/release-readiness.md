# SentinelX release readiness

**Production release blocked.** The recorded evidence describes a local working
tree on `feature/sentinelx-control-center` at the time of validation. No deployment
or frozen release artifact was verified.

## Latest validation · 2026-12-26

These are user-executed terminal results. They were not independently rerun
during the final snapshot and apply to the uncommitted working tree described
below.

| Check | User-reported result |
| --- | --- |
| Backend pytest | 627 passed, 187 skipped, 0 failed |
| Frontend `npm test` | 6 passed, 0 skipped, 0 failed |
| Ruff | Passed |
| Frontend typecheck | Passed |
| Frontend production build | Passed |

Backend skips were primarily due to unavailable explicitly configured disposable
PostgreSQL/Redis integration environments. Skipped tests are not passes. These
results do not replace the separate historical H3/H4 integration evidence below.

The supplied snapshot records branch `feature/sentinelx-control-center`, HEAD
`53e7a95dd0e74083d46168e6c04c952c3f16db78`, 68 modified tracked files,
28 untracked files, 0 staged files and 0 merge conflicts. The four documentation
updates remained present. `frontend/dist/` was ignored with no tracked or staged
changes, and no repository changes were reported during validation.

F-01 remains open, as do the production-readiness blockers below. This snapshot
does not establish a release freeze, deployment readiness or production approval.

F-01 remains an open HIGH production blocker because MFA assurance is unproven.
The existing production startup guard prevents production startup while the
assurance requirement remains unresolved. The four-document consistency review
did not newly test or assess the guard. Production approval and deployment
readiness remain withheld.

## Historical local evidence · 2026-12-23 UTC

This result applies to the local run described below. It does not automatically establish validation of a future frozen release commit. Record fresh evidence against the exact release candidate before relying on it for release approval.

In a fresh Python 3.12.16 environment installed from the updated full lock,
`python -m pytest -o addopts= -q -rs --tb=short` completed with
**590 passed, 0 failed, 164 skipped**. Of the skips, 162 required PostgreSQL
setup, including 16 opt-in ACL transition cases and mixed PostgreSQL/Redis
tests. Two directly required disposable Redis DB 15 for stream reconciliation
and callback state. Local tests include mocks, SQLite, offline migration SQL
generation and disconnected client pools. No live PostgreSQL, Redis or WorkOS
verification is established by this run.

The suite emitted one Starlette test-client deprecation warning.

## Dependency and image evidence

| Check | Evidence |
| --- | --- |
| Python · 2026-12-23 UTC | [pip-audit 2.10.1](security/python-audit/README.md) reported zero known vulnerabilities and exit 0 for each regenerated lock (36 runtime and 42 full-environment packages). |
| Frontend · 2026-12-22 UTC | npm 11.13.0 reported zero advisories for the frontend lockfile, exit 0. |
| SentinelX container | **Pending.** No Grype report is available for this working tree. The [image job](../.github/workflows/security.yml) scans the application image built in CI. Before release, review the report and verify that the promoted artifact matches the scanned build. A separate rebuild requires a new scan. |

## Audit status

| Finding | Local implementation and outstanding evidence |
| --- | --- |
| H1 | Migrator URL, session and effective identity checks implemented. Verify the target connection. |
| H2 | Migrator ownership and trigger attachment checks implemented, including append-only voice events. Verify live catalogs and trigger behavior. |
| H3 | ACL normalization and disposable PostgreSQL transition, rollback, rerun, and effective-privilege validation passed. Production PostgreSQL validation and approval remain outstanding. |
| H4 | Disposable integration evidence: consumer suite 31 passed, outbox/PostgreSQL suite 10 passed, focused isolated RDB restore 1 passed, and Redis integration 1 passed. Production-equivalent AOF backup/restore, external alerts, operator response/runbook and live recovery validation remain outstanding. Delivery remains at least once. |
| H5 | WorkOS integration and session protections implemented. Production login remains blocked on MFA assurance and WorkOS staging verification. |
| M1 | Temporary callback failures require a fresh login. Verify single-use state against Redis and the provider. |
| M2 | Explicit retention threshold and dry-run tooling implemented. Policy, legal holds and maintenance access still require approval. |
| M3 — RLS tenant settings are defense in depth, not protection against database-credential compromise. | **Accepted architectural limitation.** A database credential holder can set tenant context. Protect credentials and enforce explicit tenant authorization before setting transaction-local context. |
| M4 | [Redis connection controls](redis-security.md) implemented. Verify private routing, certificates, service ACLs, rotation, backups and alerts in deployment. |
| M5 — Operator MFA policy is unresolved. | **Unresolved production blocker.** Approve the MFA policy and verify the required assurance with the actual WorkOS provider in staging. |
| M6 | Mandatory audience documented and validated. Confirm the real token contract in staging. |

## Required before deployment or final release

- [ ] Security/IAM verifies the WorkOS issuer, subject, key discovery, rotation and outage handling. Enabling operator authentication requires a nonblank `OPERATOR_AUTH_AUDIENCE` matching the token’s `aud` claim. Production login remains blocked pending verified MFA assurance and live WorkOS staging validation.
- [ ] Platform configures separate migration and runtime PostgreSQL roles, grants least privilege, configures the runtime DSN, and runs RLS tests against that deployment role. API uses `sentinelx_api`; four workers use `sentinelx_runtime`, and only the API among application roles has column-scoped operator-session updates. Deployment must provision and verify both identities separately.
- [ ] Product/Operations approves priority codes and resolution/closure reasons. Until then priority, resolve, close, and reopen remain blocked.
- [ ] Legal/Privacy/Security approves note limits, retention, redaction, and deletion. Notes remain unavailable.
- [ ] Operations approves reporting windows, calendar semantics, and any SLAs; current metrics do not claim targets.
- [ ] Record the reviewed commit, release digests, staged rollback rehearsal and deployment evidence.

## Historical evidence only

Before remediation, the Python scans returned 65 runtime and 69 full-lock
findings. Those counts overlap and include duplicate advisory records.

The 2026-12-05 run recorded 237 passed, 0 failed and 0 skipped on isolated
PostgreSQL and Redis. Earlier Task 012 scenarios passed individually. A combined
run encountered a stale connection after an outage. The warm-cache demo took
23.814 seconds and the synthetic profile measured about 4.6 events/second.
These figures establish neither cold-start timing nor production capacity.
Competition submission details, including the candidate-supplied December 6
deadline, should be checked separately against the official source and frozen
submission record.
