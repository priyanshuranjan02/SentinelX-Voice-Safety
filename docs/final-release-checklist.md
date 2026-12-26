# SentinelX Final Release Checklist

This checklist records release decisions and evidence still requiring human review. It does not authorize staging, committing, or publishing by itself.

The December 5, 2026 checklist entries below are historical records. The working branch is `feature/sentinelx-control-center`; the recorded `develop` snapshot does not describe the current worktree. A frozen release commit and its evidence remain to be established.

Status key: `[x]` completed and locally verified or directly supplied; `[~]` evidence exists but awaits independent review; `[ ]` pending human approval/action; `[?]` not verified or not demonstrated.

## Candidate and competition details

- [~] Candidate supplied: Priyanshu Ranjan; VIT Bhopal University; college roll number 23BAI10691. Candidate must verify spelling and identifier before publication.
- [x] Confirm the public repository URL: <https://github.com/priyanshuranjan02/SentinelX-Voice-Safety> (anonymous remote access was verified on 2026-12-05).
- [~] Candidate supplied deadline: Sunday, December 6, 2026, at 5:00 PM IST. Independently verify the official competition source and submission route.
- [ ] Confirm the AI assistance disclosure against current competition rules.

## Repository and branch reconciliation — historical snapshot

- [ ] Decide which branch/release workflow is authoritative; do not merge or overwrite history without review.
- [x] Local branch observed: `develop`, HEAD `7881a0558f96421b1e955bbe0aa1893cfff27ce2`.
- [x] Public remote observed: `origin` = `https://github.com/priyanshuranjan02/SentinelX-Voice-Safety.git`; remote `develop` was at the same SHA. Remote `main` was `cf73309183aeb32171de7da4a2f111e1c1871230`, one commit ahead; its tree includes `LICENSE`, absent from local `develop`.
- [ ] Review whether the remote `LICENSE` should be included in the final submission branch.
- [x] The December 5 worktree snapshot contained 19 tracked modified files and 102 untracked files; none were staged. The submission implementation, Alembic revisions, lockfiles, tests, demo tooling, and documentation were part of that worktree and were not yet present in the public `main` snapshot.
- [ ] Review the full changed/untracked file list and select only intended submission files. `docs/archive/legacy-001_outbox_leases_and_sequence.sql` is historical reference material; decide whether it belongs in the final package.
- [ ] Inspect the final staged diff after the candidate stages only approved files. This checklist was added as an untracked file and is not staged.
- [ ] Confirm the target commit SHA only after final review and freeze. Do not substitute the current HEAD for the future submission commit.
- [ ] Verify the pushed branch and commit on GitHub after the candidate publishes through the approved workflow.

## Sensitive-file review

- [ ] Keep local `.env` out of Git and verify that no credentials or machine-specific values enter staged files. `.env` is currently ignored; its contents were not read during this review.
- [ ] Keep `.sf/` out of Git and do not publish its generated organization metadata. It is currently ignored and was left untouched and unread.
- [ ] Review `.env.example` for development-only credentials before including it; never deploy its sample values.
- [ ] Review all added source, test, benchmark, and audit-log files for secrets or unintended personal data before staging.

## Runtime and evidence — historical December 5 results

- [~] Warm-cache `make demo` evidence in existing reports: exit 0 in 23.814 seconds; image layers were cached. This prior run was not repeated in this review.
- [x] Isolated no-build-cache Compose-equivalent run: application services were built with `docker compose build --pull --no-cache`, then the disposable `sentinelx_test` / Redis DB 15 sample ran and exited 0. It reported two events, two receipts, two evaluation runs, two authenticated facts, and one idempotent replay. Combined build/run/stop commands took approximately 78 seconds; an initial attempt failed before the demo because the separate `migrate` image had not yet been built, and the corrected run succeeded.
- [?] Empty-host image-pull time remains unverified: Docker Desktop already had the pinned Python base image available. Verify on a genuinely empty image cache/reviewer machine if the 180-second cold-pull criterion is mandatory.
- [x] Isolated Compose project `sentinelx-cold-review-20261205-a7f39b` was stopped after the run; its project-scoped volumes/network were intentionally retained because destructive Docker cleanup was prohibited.
- [x] Full suite rerun against the isolated PostgreSQL/Redis project: 237 passed, 0 failed, 0 skipped in 25.29 seconds on 2026-12-05. Existing failure-injection evidence predates the final frozen commit and must be reconfirmed there.
- [ ] Obtain final independent review/approval for the exact frozen tree; current readiness report says NOT READY.
- [ ] Keep performance claims bounded: observed synthetic sustained throughput is about 4.6 events/s. The 100,000 calls/day figure is a target, not demonstrated capacity.
- [ ] Preserve the documented at-least-once delivery claim. Do not claim exactly-once delivery.
- [ ] Keep live operator OIDC, production DB role separation, approved incident taxonomies/retention, and production-scale capacity validation identified as deferred gates.
- [x] Reconciled Ruff evidence: `.venv/bin/ruff check src tests` passed on 2026-12-05; compliance matrix now records that result.

## Final candidate actions

- [ ] Candidate verifies the supplied details in `SUBMISSION.md` and confirms official deadline and submission/push rules against competition materials.
- [ ] Revisit the historical `develop` versus `main` branch difference, including the remote-only `LICENSE` commit. The current working branch is `feature/sentinelx-control-center`. Decide on branch promotion or merges against the actual release workflow; this historical item does not instruct a merge now.
- [ ] Review sensitive files and the intended file list; inspect staged diff before commit.
- [ ] Run the final checks and demo on the exact reviewed tree, recording cold-cache limitations accurately.
- [ ] Obtain independent review approval.
- [ ] Stage and commit only after the candidate approves the exact diff; record the resulting target commit SHA in `SUBMISSION.md`.
- [ ] Push only through the approved workflow and verify the published branch/SHA on GitHub.
