# Problem Number & Title: Problem 4 — AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Priyanshu Ranjan<br>
**Institution & Roll Identifier:** VIT Bhopal University — 23BAI10691<br>
**GitHub Repository Link:** https://github.com/priyanshuranjan02/SentinelX-Voice-Safety<br>
**Submission Deadline:** Sunday, December 6, 2026, 5:00 PM IST<br>
**Reviewed Implementation Commit:** `46b70242a8109fb7d14948cca603cdaf98bdb994`<br>
**Final Submission Commit:** Recorded separately after the metadata commit.

## 1. Problem Definition

Autonomous voice agents can perform sensitive actions at scale. SentinelX audits explicit, structured evidence against registered safety invariants. The challenge's 100,000 daily calls is a target workload, not a capacity claim for this prototype.

## 2. Solution Approach with use case

A producer submits timestamped transcript segments and separately authenticated structured facts. SentinelX stores each event and outbox row atomically, publishes through Redis Streams, evaluates supported facts deterministically, and retains findings, risk snapshots and operator incident history. Example: a payment action without prior same-account verification becomes a violation; missing or conflicting evidence remains unresolved.

## 3. User Interface Design wherever applicable

This submission is a backend/API and has no end-user dashboard. Operators use documented APIs and trusted local provisioning/replay commands. Live operator token verification is deferred, so protected incident routes fail closed.

## 4. System Architecture & Technical Approach

FastAPI, SQLAlchemy/PostgreSQL and Alembic form a modular monolith; PostgreSQL is authoritative. A transactional outbox feeds Redis Streams. Consumers persist idempotent receipts and append-only evaluation history. Finding and risk projectors use bounded database batches and `SKIP LOCKED`. Migrations install RLS and history-protection triggers. Delivery is at least once, never described as exactly once.

## 5. Invariants, Concurrency & Edge Conditions

Registered rules check prior verification for sensitive actions, prior consent for recording, and later human handoff for escalation. Sequence gaps, absent/conflicting facts and ambiguous order cannot silently pass. Event/fact/replay IDs and database constraints arbitrate retries and concurrent writes; consumer duplicates are deduplicated by event ID. Tests cover cross-tenant evidence, forged scope, invalid hashes/UTF-8 offsets, concurrency, replay and outage recovery. Findings cite evidence without copying transcript text. Tests use synthetic claims; they do not prove producer assertions true.

## 6. Empirical Benchmarks & Performance Metrics

One-command fresh-data sample evaluation (`make demo`) passed in 23.814 seconds including cleanup, on the local Docker host with image layers cached: two events published and consumed, two receipts/evaluations, two authenticated facts and one idempotent PASS replay. Synthetic profiles measured 4.693 unique events/s baseline (HTTP p50/p95/p99 9.42/23.46/27.94 ms), 22.952 processed events/s in a 5× burst (5.34/16.39/33.10 ms), 4.636 events/s over 60 seconds sustained, and 4.590 effective events/s with duplicate delivery; requests had zero rejections. Cold image-pull time is unverified; short runs do not prove target capacity. Full parameters are in `docs/performance-benchmark-report.md`.

## 7. Trade-Off Analysis & Scalability Limits

The modular monolith and PostgreSQL outbox favor auditability and simple recovery over distributed deployment complexity. At 10× the measured sustained rate (about 46 events/s), likely first bottlenecks to test are PostgreSQL pool/transaction saturation, hot-conversation projection locks, and bounded publisher/consumer batches; no 10× failure was measured. Redis trimming and database retention need operational sizing. Pool checkout statistics are not instrumented, the 60-second sustained sample is short, production payload/network/storage are untested, and 100,000 calls/day is not demonstrated. OIDC, production DB-role separation, approved risk parameters and incident policy remain deployment/product gates.

## 8. AI Assistance Audit Log

Codex assisted repository review, test analysis, documentation and submission tooling. A real generated PostgreSQL trigger qualification defect and its verified correction are recorded in `AI_ASSISTANCE_AUDIT_LOG.md`; no unobserved AI bug or test result is claimed. The log describes observed evidence and the candidate must confirm any additional disclosure required by the competition.
