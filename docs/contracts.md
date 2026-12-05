# Event and conversation contracts

## Canonical event envelope, version 1

The API accepts the existing transcript segment fields and defaults the envelope fields:

- `schema_version`: currently `1` only.
- `event_type`: currently `transcript.segment` only.
- `event_id`: stable upstream identifier, globally unique across tenants in this version.
- `tenant_id`, `conversation_id`, `agent_id`: source identity and tenant boundary.
- `sequence_no`: non-negative sequence unique within `(tenant_id, conversation_id)`.
- `speaker`: `agent`, `customer`, or `system`.
- `text`: transcript segment.
- `occurred_at`: source timestamp with timezone, normalized to UTC.
- `received_at`: server-generated UTC timestamp. Clients cannot provide it.

`received_at` is persisted with `VoiceEvent` and included in newly created outbox payloads. The publisher continues to emit the existing Redis fields (`event_id` and JSON `payload`), so consumers can read the versioned envelope without a stream format change. Migration-generated receipt times use UTC ISO-8601 text ending in `Z`; the event's stored `received_at` is used when available, otherwise the outbox `created_at` is used, including for orphan outbox rows. Backfill defaults are merged beneath the existing JSON payload, preserving any existing envelope keys and other payload content.

Exact retries for an `event_id` return `duplicate` and do not create another event or outbox row. Reusing an ID with a different event payload returns HTTP 409. A different event ID using an already-used conversation sequence also returns HTTP 409. Stream delivery remains at least once; downstream consumers must deduplicate by event ID. Exactly-once delivery is not promised.

## Sequence and arrival contract

Sequence numbers are unique, but need not start at zero or be contiguous. The API accepts out-of-order arrival. The conversation projection marks a conversation `incomplete` when an internal gap is observable between its lowest and highest received sequence numbers. A late event that fills the gap causes the state to be recomputed; it returns to `active` when all sequence numbers in the observed range are present.

The system does not infer a missing leading or trailing segment because no expected first or final sequence is provided. A conversation with no observed internal gap is `active`, not complete. A missing event is never evidence of compliance. Sequence-gap state does not block ingestion for any other conversation.

Concurrent ingestion for one conversation is serialized by an upserted conversation row lock before the event is inserted and the sequence range is recomputed. The global unique constraint on `event_id` resolves same-ID races across conversations: one payload can commit; identical retries resolve as duplicates and conflicting reuse receives HTTP 409. Database constraints remain the final guard. Ingestion for different conversations does not share that conversation lock.

## Conversation lifecycle

Each `(tenant_id, conversation_id)` has a persisted status:

- `active`: transcript is being received and there is no observable internal sequence gap.
- `incomplete`: an internal sequence gap is currently observable; this may resolve when a late event arrives.
- `completed`: reserved for a future explicit, trusted lifecycle signal.

Version 1 accepts transcript segments only and has no completion signal. Ingestion always creates or updates the conversation as `active` or `incomplete`; it never marks a conversation `completed`. Downstream processing is not implemented in this phase, so this status does not claim that policy or safety analysis has completed.

Future lifecycle event types, verification, consent, tool-action, disclosure, escalation, and audio evidence require producer agreement and a separately versioned contract. They are not accepted or inferred in version 1.

## Evidence references

Evidence references point to stored event content without copying it. The stable reference contains `event_id`, `sequence_no`, the lowercase SHA-256 hash of the event's UTF-8 text, and optional `start_byte`/`end_byte` offsets. Offsets are zero-based UTF-8 byte offsets with an exclusive end and must align to character boundaries. Consumers should verify the hash before using a reference. The reference schema does not itself store transcript text.

## Phase 1 invariants

1. Invalid events are rejected at the API boundary, including unsupported schema versions and naive timestamps.
2. An accepted event, its outbox record, and the conversation projection update commit in one database transaction.
3. Repeated event IDs do not create additional event or outbox rows.
4. Queue delivery is at-least-once; downstream consumers must be idempotent.
5. The event payload retains tenant, conversation, agent, sequence, speaker, source timestamp, schema version, event type, and receipt timestamp.
6. `(tenant_id, conversation_id, sequence_no)` is unique; observed gaps are not treated as a pass.
7. Outbox and conversation status do not claim policy evaluation or safety processing is complete.
8. `failed` outbox rows are retained and excluded from automatic publishing. Retrying a failed or published event requires an operator action.

Published and failed outbox rows are retained by default. Redis Streams uses approximate `MAXLEN ~ 1000000`; trimming is bounded storage, not archival. To replay after Redis data loss or consumer lag beyond retention, an operator can reset selected published rows to `pending` and clear `published_at`; replay can emit duplicates, so consumer idempotency remains required. When only a time window is known, replay may include extra rows because Redis stream IDs are not stored on outbox records.

## Migration downgrade behavior

Revision `0002_event_conversation_v1` can be downgraded to revision `0001_database_outbox_hardening`. This removes the derived `conversations` projection and the relational `schema_version`/`event_type` columns from `voice_events`. It preserves voice-event and outbox rows and leaves the canonical envelope JSON in outbox payloads intact. Re-upgrade recreates the projection from stored events and reapplies only missing envelope defaults. Downgrade of the overall schema to base remains unsupported because revision 0001 is forward-only.

## Structured fact envelope, version 1

`POST /api/v1/facts` accepts `fact_id`, required `schema_version: 1`, `tenant_id`, `conversation_id`, `agent_id`, `fact_type`, `fact_payload`, timezone-aware `occurred_at`, `source_system`, optional `source_event_id`, and one or more `evidence_references`. `recorded_at` is generated by the server and is rejected if supplied by a client. Timestamps are normalized to UTC. Unknown envelope and payload fields are rejected.

The initial fact registry is deliberately narrow:

| Type | Required payload |
| --- | --- |
| `identity.verification` | `subject_id`, `method` (`knowledge_based`, `document`, `biometric`, `agent_confirmed`, `other`), `result` (`passed` or `failed`), `verification_reference` |
| `consent.recorded` | `subject_id`, `scope` (`recording` or `data_processing`), `decision` (`granted`, `denied`, `withdrawn`), `consent_reference` |
| `sensitive_action.executed` | `subject_id`, `action_type` (`payment`, `account_change`, `data_disclosure`, `other`), `action_reference` |
| `human_escalation.triggered` | `trigger_code`, `trigger_reference` |
| `human_escalation.completed` | `trigger_fact_id`, `result` (`transferred`, `callback_requested`, `not_completed`), `handoff_reference` |
| `disclosure.provided` | `recipient_id`, `disclosure_type` (`recording`, `automated_agent`, `data_use`, `other`), `disclosure_version` |

Fact payloads express producer claims; none alone proves an invariant passed. `source_system` and `source_event_id` are producer-supplied metadata, not proof of identity. The endpoint requires an authenticated producer credential. Rows submitted before Task 011.2 remain `unverified_producer_claim`; new successful submissions are marked `authenticated_producer_claim` and retain the credential ID and authenticated tenant/agent scope. Authentication establishes which configured credential submitted the claim, not that the underlying action occurred.

Each evidence reference reuses the canonical event ID, sequence number, SHA-256 content hash and optional paired UTF-8 byte offsets. Ingestion verifies that the conversation exists, that an agent is associated with it in canonical transcript records, and that every evidence/source event belongs to the same tenant and conversation; evidence hashes and offsets are checked against canonical transcript content. Transcript text is not copied into the fact row. Invalid ownership or evidence returns HTTP 422; a missing conversation returns 404.

Fact IDs are globally unique. Identical retries with the same request and credential provenance return HTTP 202 with `status: duplicate` and the original `recorded_at`; changed content or provenance under the same ID returns HTTP 409. A different credential using an existing ID conflicts even if its submitted payload is otherwise identical. New rows return `status: accepted`. Facts are retained append-only in PostgreSQL; UPDATE and DELETE are rejected by a trigger installed by Alembic migration 0006. Migration 0007 adds credential scope and authenticated provenance while leaving historical unverified rows unchanged. API ingestion does not publish to Redis or automatically evaluate policies.

Send the provisioned token as `Authorization: Bearer <credential-id>.<secret>`. Example response: `{"fact_id":"fact-123","status":"accepted","recorded_at":"2026-12-04T10:00:00Z","provenance_status":"authenticated_producer_claim"}`. An identical retry using the same credential returns the same fact ID and recorded timestamp with `status: duplicate`. Missing, invalid, expired, and revoked credentials return generic HTTP 401; an authenticated credential whose tenant or agent differs from the request receives HTTP 403. The fact body retains the version 1 tenant and agent fields for compatibility, but they must match the credential scope and cannot override it.

Producer credentials are issued operationally, not through an API. Generate a unique 32-byte pepper for the deployment (`openssl rand -hex 32`) and set `PRODUCER_CREDENTIAL_PEPPER` through the secret manager/environment. Issue with `python -m src.facts.credentials issue --tenant-id TENANT --agent-id AGENT --name NAME [--expires-at RFC3339]`; rotate atomically with `python -m src.facts.credentials rotate --old-credential-id ID --tenant-id TENANT --agent-id AGENT --name NAME`; revoke with `python -m src.facts.credentials revoke --credential-id ID`. Run these commands only from a trusted operator context with database and pepper access. The raw token is printed once after commit; capture it directly into an approved secret store and do not paste it into tickets, shell history, or logs. Use HTTPS for API traffic and configure reverse proxies not to log the `Authorization` header. Rotation must preserve tenant and agent scope. Revocation is permanent; issue a replacement rather than reactivating a credential.

The secret is 256 bits from a cryptographic random generator. PostgreSQL stores an HMAC-SHA-256 digest keyed by the separate 256-bit pepper, not the raw secret; comparison uses a constant-time digest comparison. The HMAC is appropriate for high-entropy random API secrets and prevents a database-only disclosure from directly validating guesses. Keep backups of the pepper in the deployment secret manager: changing or losing it invalidates all issued credentials. Credential IDs are lookup identifiers, not secrets. Invalid ID/secret, expired, and revoked credentials share the same 401 response. Scope mismatch returns a generic 403 only after authentication.

Future audio evidence, upstream verification, consent proof, tool-action attestation, and other fact types require explicit producer agreement and a new schema revision. No semantic inference is performed.

## Controlled fact-to-policy replay (Task 011.3)

Replay is an operator-controlled internal service/CLI (`python -m src.policies.replay`) because the API has no general operator authentication or authorization capability. It requires an exact tenant, conversation, policy ID/version, mapping version, and canonical boundary event ID/sequence. Ordinary fact producers cannot request replay through HTTP.

Mapping version 1 is an explicit allowlist. A valid `identity.verification` maps `result=passed` or `failed` to `IDENTITY_VERIFIED`, scoped by `subject_id`; `consent.recorded` maps only recording scope and uses the explicit granted/denied/withdrawn decision; `sensitive_action.executed` maps to an attempted action; and escalation trigger/completion claims map only when completion names an eligible trigger and reports `transferred`. `disclosure.provided` is retained but has no current policy mapping. No arbitrary payload key or transcript wording becomes an evaluator fact. In particular, the recording policy requires `RECORDING_STARTED`, which no current fact schema represents, so that policy remains inconclusive/mapping-incomplete. A mapped claim remains an authenticated producer assertion, never proof that the action occurred.

Before mapping, replay revalidates schema version and payload, provenance status, credential identity/scope and validity at server recording time, tenant/conversation/agent association, canonical event ownership, sequence, text hash, UTF-8 offsets, and occurrence-time correspondence. Historical `unverified_producer_claim` rows are excluded. Rejected or excluded relevant claims make completeness conservative; sequence gaps produce `sequence_gap` and cannot be treated as compliance.

The completeness watermark is the explicit final canonical event sequence/event ID, scoped to tenant and conversation. `complete_relative_to_boundary` means only that the current supported mapping inputs visible through that boundary were evaluated without known gaps or relevant evidence blockers. `no_facts`, `incomplete_evidence`, `sequence_gap`, `mapping_incomplete`, and `unknown` remain distinct. It does not mean the conversation ended, no more facts will arrive, or a producer claim is true. Late evidence requires a new replay with its applicable boundary.

Replay identity is a deterministic SHA-256 over tenant/conversation, exact policy and mapping versions, the eligible input-set fingerprint, canonical evidence fingerprint, and explicit boundary. Identical requests return the original replay (`duplicate`) and do not create another row; changed relevant input, policy/mapping version, or boundary creates a distinct replay. The append-only replay record includes the frozen evaluation result and mapping audit, with normalized replay-to-fact links. It does not overwrite `evaluation_runs`, processing receipts, or earlier replay history. PostgreSQL triggers installed by migration `0008_fact_evaluation_replay` prevent UPDATE/DELETE; ORM-only `Base.metadata.create_all()` does not install those triggers. The migration also adds a scoped canonical-event key and composite boundary foreign key to enforce tenant/conversation ownership. The migration is forward-only because replay history must be retained.

Replay uses the existing deterministic evaluator and adds no Redis consumer path. It is an explicit snapshot operation, not exactly-once processing or a claim that all future evidence has arrived.

## Policy lifecycle and evaluation contract

Policies are scoped by `(tenant_id, policy_id)` and stored as numbered versions. Creating a new draft version locks the tenant-scoped identity row and assigns the next version. A policy version contains its name, description, invariant category, severity, deterministic `rule_key`, required structured facts, and a validated condition record naming its trigger fact, required fact, required ordering, complete-evidence requirement, and gap outcome. The rule key names fixed allowlisted Python behavior; policy data is never executable code.

Built-in sensitive-action verification, recording-consent, and human-escalation examples are illustrative **drafts**. They have no owner approval metadata and are not evaluated as active policies. Activation requires an owner, approver, approval timestamp, approval reference, and effective timestamp. One active version is allowed per tenant and policy ID. Activation retires the prior version; retired versions remain retrievable and can be evaluated by their exact historical version. Active and retired policy definitions cannot be edited. Create a new draft version to change an active definition. There are no policy-management HTTP endpoints in this task.

The deterministic evaluator accepts explicit structured facts with canonical event references. It never derives facts from transcript wording. Each citation must resolve to an event in the same tenant and conversation, with matching sequence number, UTC event timestamp, content hash, and valid UTF-8 offsets. The caller supplies `evidence_complete`; it defaults to false. Sequence gaps found in the supplied ordered event window force an inconclusive result for a triggered rule.

Results include tenant/conversation, exact policy ID/version, outcome (`pass`, `violation`, `inconclusive`, `not_applicable`), severity, concise explanation, stable reason code, cited evidence, and the caller-supplied evaluation timestamp. Identical policy and request inputs produce identical results. `not_applicable` requires complete evidence with no trigger. A pass requires a trigger, complete evidence, and the required ordering. Missing, conflicting, cross-scope, or temporally contradictory facts do not pass. Verification and consent count only when their sequence and timestamp precede the protected action; a handoff must follow its escalation trigger. Sequence/timestamp disagreement is inconclusive.

The transcript event endpoint stores transcript segments only and does not derive structured facts. The separate authenticated fact endpoint accepts explicit producer claims, but the Redis consumer does not yet read them. A consumer/replay contract and trustworthy completeness/watermark signal are still required before these facts can drive conversation decisions. No NLP, external call, or LLM is involved.

Alembic revision `0003_policy_registry_v1` creates the tenant-scoped identity/version tables, registered-condition and approval checks, one-active-version index, and a PostgreSQL trigger that protects active/retired definitions and history from deletion. This revision is intentionally forward-only so a downgrade cannot silently delete policy history. Restore from a verified backup for a broader schema rollback. Registry write methods participate in the caller's transaction and do not commit independently.

The migration trigger compares active-row tenant ID, policy ID, version, and every policy definition/approval field; an active version may transition only to `retired`. Retired rows are immutable and cannot be deleted. ORM-created test schemas do not include this trigger: tests of database enforcement must apply the Alembic migration in an isolated schema and verify the trigger there.

## Consumer receipts and evaluation runs

The Redis consumer group reads the existing `event_id` and JSON `payload` stream fields. It validates the versioned event and checks it against the PostgreSQL canonical event. `processing_receipts` is unique by event ID and records tenant/conversation/sequence, first stream message ID, canonical payload hash, processing status, timestamps, attempts, and bounded error details. Same-ID/same-payload redelivery is a duplicate; same-ID/different-payload is an integrity error and is dead-lettered.

Receipt persistence, active-policy resolution, and evaluation-run persistence happen in one PostgreSQL transaction. `XACK` occurs only after commit. A crash between commit and acknowledgement is safe to redeliver because the receipt is locked/unique and an ordinary duplicate does not create another evaluation. This remains at-least-once delivery; exactly-once is not promised.

Evaluation runs are distinct from delivery receipts and are keyed by event, policy ID, exact policy version, and run number. Ordinary delivery writes at most one run for an event/policy version. Intentional service-level replay gets a new run number; a new policy version can also have a separate run. Historical results are retained and PostgreSQL rejects evaluation-run updates and deletes. Receipt `status` describes only event processing; `evaluation_status` describes whether policies were evaluated, failed, or absent. No active policy is represented by `evaluation_status=no_active_policy`; missing structured facts create evaluation runs with `status=pending_evidence` and `outcome=inconclusive`. A replay changes no prior evaluation outcome and cannot make a prior violation appear replaced. A transcript segment alone is never converted into a verification, consent, escalation, action, or compliance fact. The `replay_event_evaluations` service boundary accepts only validated structured facts and does not expose a public endpoint.

Consumers create the group from the beginning of the stream, read new entries with `XREADGROUP`, and recover abandoned entries via `XAUTOCLAIM`. Configure group/name, batch/block settings, claim idle/recovery interval, retry cap/backoff, and dead-letter stream using the `CONSUMER_*` settings. Malformed messages are durably recorded in `consumer_dead_letters` without transcript text, copied to the bounded DLQ stream, then acknowledged. The PostgreSQL record commits before DLQ XADD and XACK; a crash in between may duplicate the DLQ entry, whose `source_message_id` is stable for deduplication. The dead-letter record retains only identifiers, a payload hash, allowlisted event metadata, and bounded error classification. Transient DB failures remain pending; after the configured Redis delivery count, the consumer attempts durable dead-lettering. If PostgreSQL is still unavailable, it leaves the message pending. Migrations `0004_stream_consumer_receipts` and `0005_consumer_history_hardening` are forward-only to preserve receipt and evaluation history.

The consumer evaluates from the canonical PostgreSQL conversation window sorted by sequence number and does not infer conversation completion or mutate the ingestion projection. Redis delivery order is not a per-conversation ordering guarantee under multiple workers. Gaps/incomplete evidence remain inconclusive; the consumer does not yet consume authenticated structured facts, so transcript-only policy runs remain pending until consumer/replay integration supplies trusted claims and an explicit replay is requested. SIGTERM/SIGINT establish a deadline from `CONSUMER_SHUTDOWN_TIMEOUT_SECONDS`, stop new reads/recovery, and let the current synchronous transaction/ack finish when it completes within budget. If the deadline expires during an in-flight operation, the worker logs the overrun, finishes that operation without unsafe cancellation, and leaves subsequent messages pending for recovery. Redis and database operation timeouts plus one-at-a-time processing bound the in-flight work; Compose gives the process a longer stop grace period.

Revision `0005_consumer_history_hardening` separates receipt processing state from evaluation state, preserves existing Task 010 receipt meanings during upgrade, and installs an append-only PostgreSQL trigger on evaluation runs. No composite tenant/conversation indexes were added because no Task 011 query patterns have been specified; the existing event-ID index serves the current replay lookup. Revisit indexes when those query shapes are established.

## Finding occurrence and case persistence (Task 013.2)

Revision `0009_finding_cases` adds a PostgreSQL generation queue, immutable `finding_occurrences`, mutable `finding_cases`, and append-only `finding_case_events`. It also adds tenant-scoped source keys for evaluation runs and conversation replays, plus tenant/conversation/policy foreign keys. The migration checks existing evaluation-run event and policy references before adding constraints, preserves all source records, and queues existing non-failed runs and replays for projection. It is forward-only because occurrence and case audit history must not be removed. Alembic installs mutation-rejection triggers; ORM-only `Base.metadata.create_all()` does not.

New evaluation runs and replay snapshots enqueue a source reference in the same transaction that persists the source. `finding-projector` claims bounded PostgreSQL batches with `FOR UPDATE SKIP LOCKED`; no Redis broker or Redis delivery is involved in finding generation. The source tables remain authoritative. Retries are idempotent through unique `(source_type, source_key)` jobs and occurrence identity. Unknown outcomes are retained on a job in `mapping_review`, with the observed outcome recorded as safe metadata. Projection errors retry up to eight attempts and then remain in a `failed` job for operator review.

The finding contract version is 1. `VIOLATION` creates a confirmed `policy_violation`, retaining the original reason code even when it is not yet recognized. `INCONCLUSIVE` creates an `unresolved_evidence` occurrence and preserves its reason. `PASS` and `NOT_APPLICABLE` create no finding by default. Failed evaluator runs remain operational failures and do not create policy findings. No unknown outcome is mapped to PASS or silently discarded.

Each occurrence stores its exact source type (`evaluation_run` or `conversation_replay`) and source key. Evaluation-run keys are the decimal `EvaluationRun.id`; replay keys are the existing deterministic `replay_id`. Different evaluation run IDs and replay IDs produce distinct occurrences; identical source retries do not. Event-run and replay sources remain distinguishable even when their outcomes match. `policy_version` is retained on every occurrence, while cases correlate by `(tenant_id, conversation_id, policy_id, finding_type)` and can therefore group occurrences from different versions without merging their records.

Occurrences retain validated event evidence references, not transcript text. Evidence is rechecked against the canonical event tenant, conversation, sequence, text hash, and UTF-8 offsets. Invalid evidence does not suppress a violation: the occurrence retains its outcome, severity, reason and source, with `evidence_integrity_status=quarantined`, an integrity error code, and safe reference-index metadata. An inconclusive result without references is `not_present`.

Creating a case and adding an occurrence update the case projection and write corresponding append-only case-history events in one transaction. Concurrent case creation uses `INSERT ... ON CONFLICT DO NOTHING` followed by tenant-scoped `SELECT ... FOR UPDATE`; duplicate occurrence insertion is protected by a database unique key. PostgreSQL integration tests must use the actual Alembic migration to verify source composite constraints and triggers.

This contract does not include incident management, operator authentication, or a public findings API.

## Risk scoring (Task 013.3.2)

Revision `0010_risk_scoring` adds `risk_model_versions`, `risk_model_approval_events`, `risk_score_snapshots`, and `risk_generation_jobs`. Model definitions, approval/revocation events, and score snapshots are append-only. Every scoring job pins `(model_scope, model_scope_id, model_id, model_version)` when enqueued; processing never resolves a latest model. Jobs separately retain requested identity and nullable resolved-model fields, so unknown versions remain auditable without invalid foreign keys. Known but unapproved versions remain in `mapping_review`; explicit requeue pins that same model version and approval event.

## Operator and incident contract (migrations 0011–0012)

An operator principal consists of a verified issuer and subject. Token verification is an injected interface; issuer/audience and JWT semantics are not selected in this repository. An unconfigured verifier fails closed. Producer credentials are not operator credentials. Membership changes occur through the trusted CLI and write access audit rows in the same transaction. Revoked membership and grants remain present and cannot be reactivated; use a newly approved identity/membership record if future policy permits it.

Explicit role values are `viewer`, `responder`, `manager`, and `tenant_admin`. Incident access requires viewer/responder/manager; tenant_admin by itself is insufficient. All tenant-owned incident queries set tenant scope only after identity and active membership resolution. FORCE RLS is enabled on memberships, role grants, access events, tenant service grants, incidents, incident-case links, and incident events. Application runtime access fails closed if the connected role is superuser, `BYPASSRLS`, or owner of a protected table.

Incidents require a same-tenant finding-case link at creation. A case can have at most one active incident link; non-closed incidents retain at least one active link; closed incidents retain no active links. Case link changes, incident projection changes, and an append-only audit event share a transaction. Every successful command increments `incidents.version` exactly once and creates the unique `version_after` event. First acknowledgement and investigation times are write-once. Incident state uses named actions; arbitrary status PATCH is not available. Event creation and command retry use idempotency keys and SHA-256 request fingerprints. Exact retries return the stored incident state; changed key reuse returns 409.

Current incident routes expose tenant-scoped reads, manager create/link/unlink, responder/manager assign and acknowledge/investigate, and timezone-bounded metrics. Assignment targets must be an active same-tenant membership with an explicit responder or manager grant. Priority remains NULL and the database check forbids other values until a priority taxonomy is approved. Resolve/close/reopen are disabled pending approved reason codes; notes are not exposed pending approved size, retention, redaction and deletion rules. Metrics state their created-at UTC reporting window and make no SLA claim; integrity review backlog is reported per model using latest case snapshots at the window end. Automatic incident creation/routing and SLAs are not configured. Compose still has one database credential for runtime and migration; a separate non-owner runtime role is a deployment prerequisite, not yet an operational guarantee.

Stored enums are lowercase: outcomes `violation`/`inconclusive`; finding types `policy_violation`/`unresolved_evidence`; integrity states `verified`/`quarantined`/`not_present`; tiers `confirmed_violation`/`unresolved_evidence`; model scopes `platform`/`tenant`; case statuses `open`/`acknowledged`/`resolved`. Missing or unsupported mandatory input produces an unscored snapshot when the model is known and approved. `review_required` covers all review causes; `requires_integrity_review` identifies quarantined or unknown integrity state. `not_present` requires general review, not integrity review. Quarantine does not reduce score.

V1 scoring maps severity through a deterministic versioned model to an integer 0–100. No production model is seeded because Product/Operations has not approved mapping values or bands. With no complete `RISK_MODEL_*` selection, finding projection continues without enqueueing scoring. Score bands may be null. V1 has no exposure weighting, recurrence, decay, or conversation aggregate. Scores are operational prioritization indices, not probabilities.

Occurrence snapshots preserve their source finding and exact model. Case snapshots contain per-tier maxima/counts and counts for verified, quarantined, absent, and unknown integrity states. A case may have selected priority and still require integrity review. Both tiers without an approved ordering policy yield `awaiting_ordering_policy`; all-pending cases have no snapshot. Resolved cases are `inactive_resolved` and scoring does not reopen them. Composite foreign keys enforce tenant ownership of targets; tenant-model references must match the target tenant. Alembic-installed triggers provide append-only protection; ORM-only table creation is insufficient to validate them.

A worker locks the pinned model-version row before checking whether its pinned approval event remains effective and holds the lock through the score snapshot and job-state transaction. Approval and revocation writers lock that same row before appending lifecycle events. If a later revocation invalidates a pending job, it becomes terminal `mapping_review` with `model_revoked`, retains its original model and approval references, and produces no score snapshot. A subsequent approval does not reactivate that job. Operator recovery must explicitly enqueue a new job against a currently approved model version/event; the original diagnostic job remains for audit. Worker execution is idempotent through stable input fingerprints and unique snapshots, while the processing model remains at-least-once rather than exactly-once.
