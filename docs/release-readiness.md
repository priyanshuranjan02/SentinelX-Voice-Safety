# SentinelX Release Readiness

**Status: NOT READY FOR FINAL SUBMISSION OR PRODUCTION RELEASE.** The backend and isolated verification pass locally, but final freeze, official-source confirmation, empty-cache setup timing, independent review, production identity and deployment gates remain. Candidate identity and the deadline have been supplied for this review and entered in `SUBMISSION.md`; verify them before publication.

## Verified in this workspace

- [x] Python 3.12 compilation.
- [x] Full pytest suite: 237 passed, 0 failed, 0 skipped against isolated `sentinelx_test` PostgreSQL and Redis DB 15 (2026-12-05; final rerun 25.29s).
- [x] Fresh/populated Alembic migration integration, including revisions 0011–0013.
- [x] RLS with a test-only non-owner role lacking superuser/BYPASSRLS.
- [x] Redis/PostgreSQL end-to-end flow, fact replay and duplicate handling.
- [x] Individual Task 012 outage, restart, pending recovery, dead-letter, duplicate delivery, and SIGTERM scenarios.
- [x] `.venv/bin/ruff check src tests`; Python compilation; offline Alembic SQL; Compose config; OpenAPI generation; `pip check`; runtime-lock/direct-pin comparison; `git diff --check`.
- [x] Fresh isolated sample evaluation: `make demo`, exit 0, 23.814 seconds including cleanup, with warm Docker image cache.
- [x] All ten Task 012 failure-injection scenarios passed when run individually on a unique isolated project.
- [x] Anonymous shallow clone of the public GitHub remote succeeded; the current local submission work is not yet published.

## Required before deployment or final release

- [ ] Security/IAM selects an identity provider and approves issuer, audience, subject, key-discovery, rotation, and outage behavior. Install and verify the adapter; until then protected operator requests fail closed.
- [ ] Platform configures separate migration and runtime PostgreSQL roles, grants least privilege, configures the runtime DSN, and runs RLS tests against that deployment role. API uses `sentinelx_api`; four workers use `sentinelx_runtime`, and the API role alone has column-scoped operator-session updates. Deployment must provision and verify both identities separately.
- [ ] Product/Operations approves priority codes and resolution/closure reasons. Until then priority, resolve, close, and reopen remain blocked.
- [ ] Legal/Privacy/Security approves note limits, retention, redaction, and deletion. Notes remain unavailable.
- [ ] Operations approves reporting windows, calendar semantics, and any SLAs; current metrics do not claim targets.
- [ ] Confirm the official competition PDF/source and final cutoff date with the coordinator. The supplied attachment was used as the requirement source; no PDF was found or independently verified.
- [ ] Verify the candidate-supplied deadline (Sunday, December 6, 2026, 5:00 PM IST) and submission route against the official competition source; no PDF was found or independently verified.
- [ ] Candidate verifies name, institution and roll identifier now populated in `SUBMISSION.md`; the target commit SHA remains intentionally blank until final review and freeze. Submission is 583 words and all eight numbered sections are present.
- [ ] Verify the 180-second setup criterion with a genuinely empty image cache or reviewer hardware. The isolated no-build-cache Compose-equivalent sample passed, but the pinned Python base image was already available; the prior `make demo` result of 23.814 seconds used cached layers.
- [ ] Candidate reviews and publishes the accepted changes through the competition workflow, then records the frozen commit SHA before the cutoff. Current worktree is uncommitted; no commit or push was made.
- [ ] Run the final release checklist on the target deployment and record the reviewed commit SHA; no commit or push was made in this work.

## Limits on current evidence

The current synthetic baseline and 60-second sustained profiles measured about 4.6 events/second; neither establishes 100,000-call/day production capacity. A previous combined Task 012 `--scenario all` run reused a stale PostgreSQL connection after its outage scenario; all ten scenarios passed in this review when run independently in fresh processes. Repository-wide Ruff now passes. Live OIDC, production migrator/runtime credential separation, approved incident taxonomies/retention, a cold-cache build and the final SHA remain outstanding.
