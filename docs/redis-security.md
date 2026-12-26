# Redis deployment controls

## Application boundary

Local development (`APP_ENV=dev` or `development`) supports plaintext Redis.
The host default is localhost port 6379, DB 0. Compose uses an unauthenticated
development instance on the internal network and publishes only on 127.0.0.1.
Keep untrusted processes off both networks. Do not deploy this instance as-is.

In staging and production, inject a different secret `REDIS_URL` into each Redis
process. With Compose the inputs are now `API_REDIS_URL`, `PUBLISHER_REDIS_URL`
and `CONSUMER_REDIS_URL`. A previous shared Compose `REDIS_URL` override must
be migrated to these inputs. Local defaults remain available. The migration
service and two projectors have no Redis dependency in the base stack.

Settings validate supplied URLs. Each Redis client requires a URL at startup
outside development, before serving requests or processing work. Use `rediss`,
a named ACL user other than `default`, a nonblank password and a valid server
hostname. Percent-encode reserved credential characters. No query or fragment
is accepted. The redis-py 5.2.1 pool requires certificate and hostname verification
using the system trust store. The consumer still requests binary responses.
Pool creation is lazy. API readiness checks PING and exposes only dependency
status. A successful ping cannot verify write permissions or worker access.

## Deployment acceptance

- Use a private endpoint, firewall rules limited to the three services, TLS-only
  listeners and a trusted certificate matching the endpoint. Never publish a
  production port publicly. Reject unknown CAs and wrong hostnames in staging.
  Verify the platform sets APP_ENV correctly. The application cannot establish
  network isolation, server policy, distinct logins or effective permissions.
- Provision three distinct users on an ACL-capable service. Disable anonymous
  and default access. Start with no permissions. Test both allowed and denied
  operations using [Redis ACL selectors](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/).
  Restrict commands to their corresponding keys, including commands inside Lua.
  Use DB 0. Other DBs require SELECT and provide no security boundary. Account
  for AUTH and client library metadata (CLIENT SETINFO) during handshake.
- Inject only the process's secret through a secret manager. Never log complete
  settings, raw validation inputs, pool options or rendered Compose secrets.
  Rotate with overlapping credentials, roll each process to recreate its pool,
  verify readiness and stream progress, then invalidate old credentials and
  close remaining old connections. Rehearse emergency revocation separately.

| Service | Default key scope | Required operations |
| --- | --- | --- |
| API | No key | PING |
| API | `sentinelx:ratelimit:*` | EVAL, INCR, EXPIRE, TTL |
| API | `sentinelx:auth:state:*` including processing leases | SETEX, EVAL, GET, SET, DEL |
| API | `sentinelx:auth:session-refresh:*` | SET, EVAL, GET, DEL |
| Publisher | `sentinelx:voice-events` and its `:event-index` key | EVAL on both, XRANGE and XADD on stream, HGET and HSET on index, XLEN, XPENDING and XINFO GROUPS on stream |
| Consumer | `sentinelx:voice-events` | XGROUP CREATE with MKSTREAM, XREADGROUP, XAUTOCLAIM, XPENDING, XACK |
| Consumer | `sentinelx:voice-events:dead-letter` only | XADD |

Adapt the exact keys to configured names. Check provider support for atomic
multi-key Lua. Verify the consumer cannot append to the source stream and
workers cannot read API keys. Do not grant administrative commands.

## Recovery and monitoring

Require persistence, no silent eviction, encrypted access-controlled backups and
a tested isolated restore. Keep PostgreSQL outbox and receipt evidence available.
Before reopening traffic after restore, invalidate stale login state and leases,
review rate-limit state, reconcile canonical deliveries and inspect pending and
dead-letter entries. Delivery is at least once. Alert on certificate expiry,
authentication/ACL errors, connectivity, memory pressure, evictions, persistence
failures, stale pending entries, failed reconciliation and outbox age. Exercise
alerts, restore and credential rotation in staging and record results.
