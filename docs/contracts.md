# Initial contracts

## Voice event
- `event_id`: stable upstream event identifier
- `tenant_id`: tenant boundary
- `conversation_id`: conversation identifier
- `agent_id`: voice-agent identifier
- `sequence_no`: monotonic sequence within a conversation where supplied
- `speaker`: `agent`, `customer`, or `system`
- `text`: transcript segment
- `occurred_at`: source timestamp

## Phase 1 invariants
1. Invalid events are rejected at the API boundary.
2. An accepted event and its outbox record are committed in one database transaction.
3. Repeated event IDs do not create additional event or outbox rows.
4. Queue delivery is at-least-once; downstream consumers must be idempotent.
5. The event payload retains tenant, conversation, agent, sequence, speaker, and source timestamp context.

## Deferred contracts
Policy evaluation result, risk score, incident, evidence span, policy version, and replay result will be specified in Phase 2 after the policy taxonomy is finalized.
