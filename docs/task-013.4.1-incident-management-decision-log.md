# Task 013.4.1 — Decision Log

This log records how the 013.4.0 incident-management baseline was refined. The original design file and independent Antigravity report were not present in the repository; the correction mapping below uses the eight review findings made explicit in the Task 013.4.1 prompt. It does not claim to resolve any unprovided reviewer comments. See the [revised contract](task-013.4.1-incident-management-contract.md).

| Finding/correction | 013.4.0 baseline | Final v1 contract | Why |
|---|---|---|---|
| 1. Responder resolution authority | Resolution actor permission was not final | Responders and managers may resolve `investigating` incidents; managers alone may close and reopen | Adopted exactly as directed; update transitions, role matrix, and API consistently |
| 2. Polymorphic audit actors | Actor identity was not constrained clearly enough | Separate nullable `actor_operator_id` and `actor_service_id`, explicit actor-shape CHECK, composite tenant FKs; membership rows are soft-revoked and retained; service actors require provisioned tenant grants | Keeps human and service identities distinguishable and historical references valid |
| 3. RLS boundary | RLS was described as a design option/deployment concern | Separate migrator/runtime roles; runtime is not owner and has no `BYPASSRLS`; FORCE RLS on tenant-scoped incident and membership/grant tables; tenant setting follows validated principal/membership; worker scope is explicit per tenant | Makes RLS a concrete requirement and identifies current Compose role setup as a deployment blocker |
| 4. Versioning coverage | Concurrency rules did not enumerate every mutation | Every incident mutation—including notes, links, assignment, priority, and transitions—requires expected version, conditional tenant/id/version update, one version increment, and an event in one transaction; stale version is `409` | Prevents unversioned history and lost updates |
| 5. Timestamp meaning | First and later lifecycle timestamps were not sufficiently distinguished | `first_acknowledged_at` and `first_investigated_at` are write-once; reopening does not reset them; current resolution and latest-transition times have separate meanings; event history preserves every transition | Keeps first-response metrics stable across reopen cycles |
| 6. Active case-link invariant | Link lifecycle did not fully define resolved/closed behavior | Every non-closed incident has at least one active case link; final unlink is rejected; resolved retains links; close deactivates them; case reuse is allowed only afterward; post-resolution occurrences do not reopen | Avoids orphaned active incidents and duplicate active ownership |
| 7. Tenant administrator separation | Tenant-admin incident permissions were ambiguous | `tenant_admin` manages memberships/grants only; incident reads/writes require explicit viewer, responder, or manager grant | Prevents administration from silently implying access to investigation data |
| 8. Cross-finding-type linking and risk view | Multi-case and cross-tier presentation were underspecified | One incident may link different finding types; each linked case shows its own snapshot/model/version/score/as-of/integrity flag; no cross-tier precedence or incident score | Preserves Task 013.2 correlation and Task 013.3.2 scoring semantics |

## Product/Operations decision status

No Product/Operations, Security, Legal, or identity-provider approval was supplied. The decision register in the revised contract records the nine requested items as pending or deferred, with owners and implementation dependencies. Task-directed contract rules are adopted as design requirements; this is not represented as separate organizational approval.

## Preserved baseline history

The 013.4.0 baseline remains: incidents are separate operational work items over immutable findings and risk snapshots; v1 creation is manual; case links preserve source traceability; incident actions have append-only audit history; scoring does not dictate incident status or priority; and no incident microservice, Redis consumer, or automatic routing is introduced. The revised contract supersedes ambiguous details while leaving Tasks 008–013.3.2.1 frozen.
