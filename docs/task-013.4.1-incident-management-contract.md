# SentinelX Task 013.4.1 — Incident Management Contract

**Status:** Accepted design baseline. Identity/authorization and the gated incident persistence/API subset are implemented in migrations 0011–0014; policy-dependent and deployment-gated operations remain unavailable. WorkOS session code exists but is disabled by default and not verified against an external WorkOS environment.
**Contract baseline:** Task 013.4.0, refined by the eight required corrections in the Task 013.4.1 prompt.
**Implementation gate:** Product/Operations and identity/deployment decisions in the decision register remain pending unless explicitly identified as a task-directed contract rule.

## 1. Baseline and repository fit

The referenced `docs/task-013.4.0-incident-management-design.md` and the independent Antigravity report were not present in the repository at the time of this design. The original 013.4.0 design was delivered in the prior conversation. This document preserves its principal decisions in §2 and records each revision in [the decision log](task-013.4.1-incident-management-decision-log.md). The correction mapping is limited to the findings made explicit in the current task; it does not claim to reproduce unprovided reviewer text.

Repository inspection confirms the following current boundaries:

- `FindingCase` is mutable and keyed by `(tenant_id, conversation_id, policy_id, finding_type)`. Its current lowercase statuses are `open`, `acknowledged`, and `resolved`.
- `FindingOccurrence` is immutable and identifies an exact evaluation run or conversation replay. It retains policy version, outcome, severity, reason, evidence references, and evidence-integrity status.
- `FindingCaseEvent` is append-only history for case creation, occurrence addition, and status changes. It is not an incident audit log.
- `RiskScoreSnapshot` is immutable and target-specific. It carries model/version and approval identity, scoring fields, review flags, and an input fingerprint. Risk scores are operational prioritization indices, not probabilities.
- `RiskGenerationJob` is durable and version-pinned. A pending job whose pinned approval is invalidated by revocation becomes terminal `mapping_review` with `model_revoked`; existing snapshots remain historical records.
- Cases cannot contain both finding types under the current correlation key. An incident may link cases of different finding types, but incident scoring must not combine those case snapshots or invent cross-tier precedence.
- The current API has producer-authenticated event/fact, health, operator-session, and gated incident routes. Operator token verification remains provider-neutral and fail-closed. WorkOS session routes are disabled by default until full server configuration is supplied; provisioned membership, role checks, transaction-local tenant context, RLS, and incident authorization remain authoritative.
- Tenant IDs are strings; there is no tenant registry table. At contract inspection the migration head was `0010_risk_scoring`; implementation has since added revisions `0011_operator_identity`, `0012_incident_persistence`, and `0013_access_event_update_guard`.

The 013.4.0 baseline decisions retained here are: incidents are work items distinct from findings and risk snapshots; v1 creation is operator initiated; incidents require finding-case provenance; case links are explicit; cases can recur without automatically reopening incidents; incident events and notes are append-only; incident mutations are tenant scoped and versioned; and no Redis incident consumer or microservice is introduced.

## 2. Domain and relationship contract

| Entity | Contract |
|---|---|
| Finding occurrence | Immutable detection record. Incident actions never update or delete it. |
| Finding case | Existing mutable projection of related occurrences. Its Task 013.2 correlation key and status meanings remain unchanged. |
| Risk snapshot | Immutable score/aggregation for one occurrence or one case under an exact model and input. Incident views display snapshots independently. |
| Incident | Tenant-scoped operational work item with a mutable current projection and append-only command history. |
| Incident-case link | Current/historical relation from an incident to a finding case, with link/unlink actions recorded in incident events. |

Cardinality and creation rules:

1. An incident must be created atomically with at least one same-tenant finding-case link. Case-less incidents are unsupported in v1.
2. One incident may link multiple finding cases, including different finding types, only by explicit operator action.
3. A finding case may link to incidents over time, but may have at most one active incident link at a time.
4. New occurrences update their existing case. They do not create an incident automatically or reopen an incident.
5. Incident merge, split, and a `superseded` lifecycle state are unsupported in v1. A duplicate can be closed with an approved duplicate reason and a same-tenant related-incident reference; this does not merge or transfer audit history.
6. An incident does not equal one occurrence, one case snapshot, or one risk snapshot. The trace path is incident → case link → case → occurrence → evaluation run/replay and, where present, risk snapshot.

**Why and integration:** This adds an operational layer without replacing the immutable Task 013.2 evidence or Task 013.3.2 score history. No existing source rows are backfilled into incidents.

## 3. Lifecycle contract

The incident statuses are lowercase `open`, `acknowledged`, `investigating`, `resolved`, and `closed`. A route accepts named actions, never an arbitrary status assignment.

| Current | Next | Authorized actor | Required data |
|---|---|---|---|
| New | `open` | Manager | Same-tenant initial case, creation idempotency key |
| `open` | `acknowledged` | Responder or manager | Expected version; first acknowledgement timestamp is set once |
| `open` | `investigating` | Responder or manager | Expected version; first investigation timestamp is set once |
| `acknowledged` | `investigating` | Responder or manager | Expected version |
| `investigating` | `resolved` | **Responder or manager** | Expected version, nonblank reason and explanation; validated evidence references when the resolution claims remediation or verification |
| `resolved` | `investigating` | Manager only | Expected version and explicit reopen reason |
| `resolved` | `closed` | Manager only | Expected version and nonblank closure reason |
| `closed` | — | — | Terminal; a later episode uses a new incident |

All other transitions are rejected with `409`. In particular, `open → resolved`, `acknowledged → resolved`, and any transition from `closed` are invalid. A responder may resolve an incident, but cannot close or reopen it. Only a manager may close or reopen.

Resolution requires a reason code from the approved taxonomy and an operator explanation. Evidence references are required when the operator claims a specific violation was remediated or verifies a particular action. Administrative dispositions must explain why resolution is appropriate and must not fabricate evidence. The allowed reason taxonomy and exact rules for evidence-required cases remain pending Operations approval.

Timestamp semantics:

- `first_acknowledged_at` is set only on the first explicit acknowledgement and is never reset.
- `first_investigated_at` is set on the first entry into `investigating` and is never reset, including after reopen.
- `current_resolved_at` is set on the current resolution and cleared on reopen. Every resolution timestamp remains in event history.
- `closed_at` is set once on terminal closure.
- `last_transition_at` and `updated_at` reflect the latest successful mutation; they are not first-occurrence timestamps.

Finding-case status does not drive incident status. Resolving a case does not resolve an incident. An occurrence arriving after resolution is visible as post-resolution case activity and does not change incident status automatically.

**Why and integration:** Separate state machines prevent a case projection or late risk job from silently closing/reopening operator work. No change to finding-case statuses is proposed.

## 4. Case-link invariant

Every incident whose status is not `closed`—including `resolved`—must have at least one active case link.

- Reject an unlink operation that would remove the final active link from a non-closed incident with `409`.
- Resolved incidents retain active links until closure.
- Closing an incident deactivates all its active links atomically with the close action and its audit event. The links remain historical rows.
- A case becomes eligible for a new incident only after its prior active link is deactivated by closure.
- Link or unlink is permitted only while the incident is `open`, `acknowledged`, or `investigating`; link changes on a resolved incident require an explicit reopen first.
- A newly linked case must belong to the same tenant. Different finding types are allowed.
- On resolution, record the linked case versions in the resolution event. If any linked case version later advances, expose `post_resolution_activity=true`; do not auto-reopen.

Enforce the active-link uniqueness `(tenant_id, case_id) WHERE unlinked_at IS NULL` and use a deferred database constraint trigger to check the non-closed incident has at least one active link at commit. Link rows hold `linked_event_id` and `unlinked_event_id`; actor attribution lives in those append-only incident events, avoiding a second ambiguous actor field on the link projection.

## 5. Creation, idempotency, and correlation

Creation remains manual in v1. No automatic creation is based on finding type, policy category/severity, risk score, score band, or integrity-review flag. This works when production scoring is disabled and avoids unapproved thresholds.

- `POST /incidents` requires one initial case and a client idempotency key.
- Creation identity is `(tenant_id, actor_operator_id, idempotency_key)`; persist a canonical request fingerprint.
- Same key and same fingerprint returns the existing incident. Same key with different content returns `409`.
- The active-case-link unique constraint arbitrates concurrent incident creation for a case. The losing authorized request gets `409` and may be given the already-active incident ID.
- There is no fuzzy correlation by conversation, agent, policy, time window, or score.
- Additional cases are added to an existing incident by explicit link action. No cross-case risk score or automatic priority is calculated.

Automatic routing/creation is deferred unless Product/Operations approves a versioned deterministic rule set. If introduced later, use a durable PostgreSQL job with an explicit routing-rule version and idempotency key; do not extend the finding projector or Redis delivery path.

## 6. Risk display and incident priority

Incident priority, policy severity, risk score, evidence integrity, and incident status remain distinct fields/concepts.

For each linked case, return its latest applicable risk snapshot independently, including model ID/version, approval event identity, score and band if available, snapshot creation time (“as of”), scoring status, `review_required`, and `requires_integrity_review`. If no snapshot exists, report the available job state or no snapshot; never substitute zero.

Do not aggregate across cases, tiers, or model versions. A selected case priority is not evidence verification. Quarantined evidence never reduces the underlying risk score. Preserve `requires_integrity_review` separately from score and incident priority. If a pending job is later rejected as revoked, preserve the historical model-revocation diagnostic; do not modify incident status or existing snapshots.

For v1, incident priority is operator-assigned and nullable until set. Do not map score, severity, or integrity status to it. A priority change requires an approved priority code, expected version, actor, and reason. Priority labels and meanings remain pending Product/Operations approval. Incidents remain workable with an unset priority while production scoring is gated.

## 7. Operator identity, roles, and authorization

Authentication, membership, and authorization are separate checks:

1. Authenticate a stable operator principal from a validated identity assertion. WorkOS is selected. Enabling operator authentication requires a nonblank `OPERATOR_AUTH_AUDIENCE` matching the token’s `aud` claim. Production login remains blocked pending verified MFA assurance and live WorkOS staging validation.
2. Resolve an active membership for the selected tenant. The tenant must be authorized for that principal; request-body tenant values cannot establish scope.
3. Check the explicit role grants for the requested operation.

Proposed roles and permissions:

| Role | Incident permissions |
|---|---|
| `viewer` | Read incident lists, details, linked cases, snapshots, notes, and events |
| `responder` | Acknowledge, start investigation, resolve, assign/reassign/unassign, add notes |
| `manager` | All responder actions plus create, link/unlink cases, set priority, close, reopen |
| `tenant_admin` | Manage tenant memberships and role grants only; **no implicit incident read or write access** |

Incident access requires an explicit `viewer`, `responder`, or `manager` grant. A tenant administrator must also hold one of those grants to access incidents. System and worker principals are separate from human roles and receive only explicit service grants per tenant and action.

Producer credentials remain producer authentication only. They cannot authenticate incident operators.

## 8. Audit actor and service identity contract

`incident_events` stores separate nullable actor references:

- `actor_operator_id` references `tenant_operator_memberships(tenant_id, operator_id)`.
- `actor_service_id` references a tenant-scoped service grant for a provisioned system or worker identity.
- `actor_type` is `human`, `system`, or `worker`.

Enforce this check:

```sql
(actor_type = 'human' AND actor_operator_id IS NOT NULL AND actor_service_id IS NULL)
OR
(actor_type IN ('system', 'worker') AND actor_operator_id IS NULL AND actor_service_id IS NOT NULL)
```

Human membership rows are soft-revoked and retained; do not delete memberships referenced by historical events. Role grants can be revoked without deleting the principal or membership. The event remains attributable after the operator loses access.

Provision service identities through a trusted deployment/operations process, never a public API. Use a global `incident_service_identities` registry plus tenant-scoped `tenant_incident_service_grants`; constrain event actor references with a composite FK `(tenant_id, actor_service_id, actor_type)` to the grant. Grants carry active/revoked state and permitted action scope and are retained after revocation. Service credentials/secret material are not stored in these tables. A service actor must have an active grant for that tenant and action.

Apply the same attribution model to case-link audit records: the link projection references link/unlink event IDs; those events carry the actor columns and check above. If any future link table duplicates actor columns, it must use the same mutually exclusive operator/service check and composite FKs.

## 9. RLS and deployment security boundary

### Design requirements

- Migration ownership and runtime access use separate PostgreSQL roles.
- `sentinelx_migrator` owns incident/auth tables and runs Alembic. It is not used by API or workers.
- `sentinelx_runtime` does not own incident tables, is not superuser, and has no `BYPASSRLS`.
- Enable and `FORCE ROW LEVEL SECURITY` on every tenant-scoped incident and operator-membership/service-grant table. Global operator identity and global service-identity registries are not tenant tables; access is restricted to required lookup/provisioning operations.
- Policies fail closed when tenant context is absent. Use transaction-local `SET LOCAL app.tenant_id` only after the FastAPI dependency validates the operator principal and confirms the selected tenant membership. A requested tenant alone is insufficient.
- Resolve the operator’s memberships through a narrowly scoped self-membership lookup bound to the validated operator ID; after confirming membership, set the tenant context from that membership. Bind all application SQL parameters.
- Every incident query still includes tenant predicates and composite FKs; RLS is defense in depth, not a substitute for application authorization.
- `tenant_admin` role grants do not bypass RLS or incident role checks.

### System and worker access

No silent tenant-scope bypass is allowed. A worker must identify itself, verify an active tenant service grant for the action, set `app.tenant_id` transaction-locally for that one tenant, and commit/rollback before switching tenants. It cannot use the migration role, table ownership, superuser, `BYPASSRLS`, or a global tenant wildcard. All service-originated incident changes include the service actor and a reason in the event ledger. No incident automation worker is in v1.

### Deployment prerequisites

Compose separates the Alembic migration credential from the application runtime credential, and the trusted provisioning CLI has its own URL. API uses `sentinelx_api`; workers use `sentinelx_runtime`, and only the API among application roles has operator-session access. Production must provision these roles in its secret manager, verify ownership/grants under the actual runtime identities, and test FORCE RLS plus transaction-local context cleanup. Local Compose configuration is not evidence of production role readiness.

Custom PostgreSQL settings are context markers, not cryptographic identity. They must only be set by the validated application/service dependency; SQL injection prevention, least privilege, and parameterized queries remain required.

## 10. Optimistic concurrency and command transaction

Every incident-mutating command requires `expected_version`, including notes, case link/unlink, assignment/unassignment, priority changes, and all status actions. Read-only endpoints do not require it.

For each new command, in one transaction:

1. Validate principal, membership, role, tenant RLS context, idempotency key, and input.
2. Apply `UPDATE incidents SET ..., version = version + 1, updated_at = now()` with predicates on `tenant_id`, incident ID, and `version = expected_version`.
3. Insert the corresponding append-only event with previous and new values and `version_before`/`version_after`.
4. Apply any note/link projection changes and event-reference rows.
5. Commit. Any failure, including event persistence failure, rolls back the full command.

A zero-row conditional update is a stale version or absent/out-of-tenant incident and returns `409` for a known in-tenant incident, `404` for absent/out-of-scope IDs. Concurrent updates never silently overwrite one another.

Each successful command increments the incident version exactly once and appends one primary command event. Link deactivation rows on close are included in that closure event’s recorded link changes. Notes also increment `version` and `updated_at` and append a note-added event; they are not exempt because they alter incident history. Retries use an event command key and request fingerprint: exact retry returns the original result; key reuse with changed content returns `409`. Check for an existing idempotent command before rejecting its old expected version, so a legitimate retry remains stable.

Creation starts at version 1 and inserts a creation event with versions 0 → 1. The active-link invariant is checked at transaction commit. `first_acknowledged_at` and `first_investigated_at` are write-once; reopen does not reset them. `current_resolved_at` can clear on reopen, while every transition timestamp remains in append-only event history.

## 11. Proposed tables and constraints

| Table | Purpose and core rules |
|---|---|
| `operator_identities` | Global stable `(issuer, subject)` identity; unique pair; soft deactivation. No incident privilege implied by identity alone. |
| `tenant_operator_memberships` | Tenant/operator relationship; unique `(tenant_id, operator_id)`; soft revocation; referenced by human audit actors and assignee FKs. Never hard-delete a referenced row. |
| `tenant_operator_role_grants` | Explicit role grants per tenant/operator; `tenant_admin` is separate from incident roles; soft revoke and audit membership changes. |
| `incident_service_identities` | Deployment-provisioned system/worker identifiers, type, and active state; no secret material. |
| `tenant_incident_service_grants` | Tenant-scoped active service identity/action grants; composite unique key used by service actor FKs; retained after revocation. |
| `incidents` | Tenant-scoped ID, status, nullable manual priority, current assignee, immutable first timestamps, current resolution/closure timestamps, version, created/updated times, creator and create idempotency fingerprint. Unique `(tenant_id, id)` and tenant-scoped idempotency key. |
| `incident_case_links` | Tenant, incident, case, linked/unlinked times and event references. Composite FKs to incident/case; partial unique active case link. Projection updated only in transaction with matching event. |
| `incident_events` | Append-only command history with tenant/incident, event sequence or version pair, action, polymorphic actor columns, idempotency identity/fingerprint, before/after JSON, reason, event time. Unique command key and `(tenant_id, incident_id, version_after)` for primary mutations. |
| `incident_notes` | Append-only bounded operator notes, tenant-safe incident/event FKs, author event identity; retention and redaction policy required before production. |
| `incident_event_evidence_refs` | Optional validated references from an incident event to a same-tenant occurrence/canonical event, sequence, content hash, and UTF-8 offsets. No transcript text. |

All tenant-owned references use composite FKs containing `tenant_id`, with `ON DELETE RESTRICT`. Checks enforce status/actor enums, nonnegative versions, actor-column shape, resolution/closure reason requirements, and case-link shape. Append-only triggers reject update/delete of event, note, and evidence-reference history. Incident and link projections are mutable only through the command service; consider a deferred constraint trigger to enforce status-transition and active-link invariants against direct SQL as well as the application path.

Indexes: `(tenant_id, status, updated_at)` for backlogs; `(tenant_id, assignee_operator_id, status, updated_at)` for responder queues; `(tenant_id, incident_id, created_at, id)` for event timeline; active-link partial unique index on `(tenant_id, case_id)`; link-history lookup `(tenant_id, incident_id, linked_at)`; role lookup `(tenant_id, operator_id, role, revoked_at)`.

No hard deletes or cascading deletes for incident audit data. Retention, legal deletion, and note redaction remain pending. Revisions `0011`–`0013` were added after `0010_risk_scoring`; existing revisions `0001`–`0010` remain unchanged. Incident history migrations are forward-only; `0013` has a reversible trigger-only downgrade that removes its UPDATE guard while retaining the existing DELETE guard.

## 12. API and authorization matrix

Prefix: `/api/v1/incidents`. All requests require validated operator authentication and tenant membership. Tenant is selected from an authorized membership, not accepted as authoritative body data.

| Operation | Required role | Concurrency/idempotency and outcomes |
|---|---|---|
| `GET /incidents`, `GET /incidents/{id}`, `GET /incidents/{id}/events` | `viewer`, `responder`, or `manager` | Tenant scoped; cross-tenant/absent IDs return `404`; cursor pagination for events |
| `POST /incidents` | `manager` | One initial case and idempotency key; `201` new, replay returns same incident, changed-key payload `409` |
| `POST /{id}/cases` and `/cases/{case_id}/unlink` | `manager` | Expected version; same-tenant case; active elsewhere/final unlink conflict `409` |
| `PUT /{id}/assignee` | `responder` or `manager` | Expected version; target must be active same-tenant member; unassignment has reason |
| `POST /{id}/actions/acknowledge` and `/investigate` | `responder` or `manager` | Expected version; named transition only |
| `POST /{id}/actions/resolve` | **`responder` or `manager`** | Expected version, reason/explanation, applicable validated references |
| `POST /{id}/actions/close`, `/reopen` | `manager` | Expected version and required reason; closed is terminal |
| `POST /{id}/notes` | `responder` or `manager` | Expected version; bounded note; append-only |
| `PUT /{id}/priority` | `manager` | Expected version; approved manual priority code and reason |

Common responses: `401` unauthenticated, `403` authenticated but missing explicit role, `404` absent/out-of-tenant resource, `409` stale version/invalid transition/link/idempotency conflict, `422` invalid fields, `503` persistence unavailable. `tenant_admin` alone receives `403` for every incident operation.

All v1 actions are synchronous PostgreSQL transactions. Notifications, automatic routing, and external integrations are deferred; no external service call is made while holding incident locks.

## 13. Operational metrics

Measure time to first acknowledgement, time to first investigation, time to resolution, open backlog by status, reopened rate, unassigned age, integrity-review backlog, and incident counts by finding type, policy category/severity, and manual priority. Define clock basis (calendar/business hours), reopened-interval treatment, reporting windows, and SLA targets with Operations. No numeric SLA is proposed here.

For multiple linked cases, integrity-review display is the OR of the independently displayed case/occurrence integrity-review states; do not synthesize a risk score. Missing snapshots are “not available/pending/gated” according to the underlying job state, not score zero. Product/Operations must approve backlog inclusion rules and target thresholds.

## 14. Failure handling

- Duplicate create or command: return the original for same key/fingerprint; reject changed content under the same key.
- Concurrent create for one case: active-link unique constraint selects a winner; loser receives `409` with no tenant data leak.
- New occurrence after resolution: show post-resolution activity based on the case version captured at resolution; no automatic reopen.
- Late risk snapshot or revoked model job: show the new immutable snapshot or diagnostic per case; do not mutate incident priority/status or rewrite prior snapshots.
- Missing/quarantined evidence: preserve integrity flags independently; never imply evidence is verified from a score or selected priority.
- Cross-tenant references: reject in authorization, RLS, and composite FKs.
- Concurrent notes, assignment, link, priority, or lifecycle commands: one version succeeds; stale command gets `409`.
- Unauthorized access: deny before mutation; security diagnostics are separate from incident audit history.
- Event/audit insert failure: roll back projection, note, and link changes in the same transaction.
- Service identity revoked: reject new commands under that grant; preserve existing events and FK targets.
- Process interruption: PostgreSQL transaction rolls back or commits atomically; clients can retry with the same idempotency key.
- Merge/split or retention request: unsupported until separately approved; never delete audit or source history as a shortcut.

## 15. Product/Operations decision register

No external Product/Operations, Security, Legal, or identity-provider approval was supplied. “Pending” is not an approval. Task-directed contract choices are recorded in this document but do not imply external sign-off.

| Decision | Proposed v1 default | Owner/approver | Status | Implementation dependency |
|---|---|---|---|---|
| Identity provider and issuer/subject contract | Provider-neutral verified principal adapter; stable issuer+subject; explicit issuer/audience validation | Security/IAM and Product | Pending | Blocks all incident API exposure |
| Membership provisioning and revocation | Trusted out-of-band provisioning; soft revoke; immutable membership/event history | Security/IAM and Tenant Operations | Pending | Blocks authenticated incident access and actor FK rollout |
| Incident role capabilities and separation of duties | Viewer/responder/manager incident grants; tenant admin membership-only; responder may resolve; manager alone closes/reopens | Product/Operations and Security | Pending external sign-off; task-directed role contract adopted | Blocks final authorization policy; implementation must preserve explicit role separation |
| Priority code taxonomy | Nullable/unassigned by default; manually set only after code semantics are approved; no score mapping | Product/Operations | Pending | Blocks priority assignment; does not block creating an unprioritized incident |
| Resolution and closure reason taxonomy | Require reason plus explanation; evidence references when remediation/verification is claimed | Product/Operations and Compliance | Pending | Blocks resolution/closure API enum finalization |
| Notes size, retention, redaction, and legal deletion | Bounded append-only notes; no hard delete; define redaction/retention policy before production | Legal/Privacy and Security | Pending | Blocks production note retention policy |
| RLS deployment prerequisites | Separate migration, API, and worker runtime roles; API/runtime no ownership/BYPASSRLS; FORCE RLS; validated transaction-local tenant context | Platform/Security | Pending operational validation; design requirement adopted | Blocks production API deployment until roles/policies are tested |
| Team/queue requirements and operational SLAs | Single assignee and unassigned queue; defer teams; define targets and business-hours semantics separately | Operations | Pending | Blocks team routing and SLA claims; single assignee can be implemented after authorization |
| Automatic incident creation/routing | Deferred; no threshold or implicit creation | Product/Operations | Deferred | Requires separately approved, versioned routing policy and durable job design |

## 16. Implementation milestones

1. **013.4.2 — Decision closure and operator identity:** verify the WorkOS verifier/session against an approved staging environment before enabling live operator login, then close remaining reason-taxonomy decisions. Provider-neutral membership, role, RLS, and incident authorization remain authoritative.
2. **013.4.3 — Persistence and mutation service:** add new revisions after 0010, tenant-safe tables/FKs, actor checks, RLS, active-link invariant, append-only history, idempotency, and versioned command service.
3. **013.4.4 — Authenticated incident API:** implement list/detail/events and named actions with the role matrix, expected-version behavior, and live tenant-isolation tests under the runtime DB role.
4. **013.4.5 — Operations metrics and retention controls:** implement approved timing/backlog metrics and note retention/redaction policy.
5. **013.4.6 — Optional routing:** only if automatic creation is approved; add a versioned durable PostgreSQL job and do not alter finding or Redis delivery semantics.

**Design verdict:** Ready for independent review of the revised contract. Not ready for implementation until the blocking decisions above are closed and deployment prerequisites are validated.
