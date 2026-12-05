# AI Assistance Audit Log

## Incident 1 — PostgreSQL trigger column qualification

- **When:** 2026-12-05, during Tasks 013.4.2–013.4.3 implementation.
- **AI-generated change:** The immutability-trigger helper built a row expression using `ROW(NEW.{columns})`, where `columns` was a comma-separated list. PostgreSQL therefore received `ROW(NEW.tenant_id, operator_id, created_at)`; only the first field was qualified.
- **How it was found:** The live PostgreSQL authorization integration test attempted soft membership revocation. PostgreSQL reported `column "operator_id" does not exist` in `guard_tenant_operator_memberships()`.
- **Diagnosis:** The generated PL/pgSQL expression treated later unqualified names as variables rather than record fields. Static compilation and offline Alembic SQL generation did not exercise the trigger at runtime.
- **Fix:** Generate explicit `NEW.<field>` and `OLD.<field>` expressions for every identity column before composing each `ROW(...)` comparison.
- **Verification:** The focused live identity/RLS run passed after the fix; subsequent incident/operator/migration PostgreSQL runs and the full suite passed. The actual outputs are reported in the project completion response; this log does not claim production validation.

No other AI-generated defect is included here without a corresponding observed failure and verified repair.

## Submission-readiness assistance — isolated execution path

- **When:** 2026-12-05.
- **AI-assisted work:** Repository audit, compliance/invariant/security documentation, and a `make demo` wrapper that creates an isolated Compose project and runs the sample evaluation.
- **Observed pre-existing defect:** The Task 012 Compose override changed the PostgreSQL database to `sentinelx_test` but left the base PostgreSQL health check targeting `sentinelx`, and did not override `risk-projector`'s `DATABASE_URL`. A fresh sample environment could fail health checks or send a worker to the application database.
- **Fix:** The isolated override now checks `sentinelx_test` and applies the test environment to `risk-projector`. A one-command runner creates a unique project, waits for API readiness, runs the existing end-to-end smoke workflow, and removes only that project's labelled resources.
- **Verification:** `make demo` completed with exit status 0 in 23.814 seconds including cleanup (`2026-12-05T05:44:14.083997Z`–`2026-12-05T05:44:37.897713Z`). It reported two events/outbox publications/stream entries/receipts/evaluation runs, two authenticated facts, one idempotent duplicate replay and a PASS replay. No production database was used; Docker image layers were cached.
- **Limit:** This validates the local isolated Compose workflow, not clean-host image-pull time, production credentials, or target-scale capacity.

Codex also prepared the requested submission matrices and disclosure documents from the repository and observed test outputs. Antigravity was used for independent conditional reviews during the task sequence; the candidate should confirm any additional disclosure required by competition rules. The candidate supplied the name, institution, roll identifier, and Sunday, December 6, 2026, 5:00 PM IST deadline for this release review. Those details are recorded in `SUBMISSION.md`; final independent review and the target commit SHA remain pending.
