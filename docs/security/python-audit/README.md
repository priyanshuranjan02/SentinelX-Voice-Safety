# Python dependency remediation · 2026-12-23 UTC

Python 3.12.16 and pip-audit 2.10.1 against PyPI. Counts are scanner rows.
The full lock includes runtime. Repeated IDs also occur within each file.

## Isolated PR evidence

Base: `origin/main` at `1cc4226ac4605320e313f00b5127b061efc0d217`.
Both baseline locks were read directly from Git. Both reduced candidate locks
were independently scanned after the dependency-usage review.

| Lock | Base scan / exit | Candidate scan / exit |
| --- | --- | --- |
| Runtime | [29 rows, 16 IDs, 7 affected packages](origin-main-requirements-runtime.lock.json) / 1 | [29 packages, zero findings](after-requirements-runtime.lock.json) / 0 |
| Full | [35 rows, 19 IDs, 10 affected packages](origin-main-requirements.lock.json) / 1 | [38 packages, zero findings](after-requirements.lock.json) / 0 |

The base has 19 distinct IDs across both locks. For this comparison the
advisory inventory below applies to AnyIO, h11, idna, Mako, python-dotenv,
setuptools and Starlette in both locks, plus certifi, Pygments and pytest
in the full lock only. PyJWT and cryptography are absent from both
the base and candidate. The operator verifier is an injected protocol
(`src/operators/identity.py`), and producer credentials use standard-library
HMAC-SHA256 (`src/facts/credentials.py`). Neither requires either package.
HTTPX remains development-only for FastAPI TestClient in
`tests/test_operator_identity.py` and `tests/test_fact_ingestion_postgres.py`.
Only the full lock therefore includes HTTP Core and certifi. FastAPI requires
annotated-doc transitively. The explicit greenlet pin preserves SQLAlchemy’s
Linux dependency when generating locks on macOS arm64.

### Exact lock delta

| Package | Base runtime | Base full | Candidate runtime | Candidate full |
| --- | --- | --- | --- | --- |
| annotated-doc | — | — | 0.0.2 | 0.0.2 |
| anyio | 4.7.0 | 4.7.0 | 4.14.2 | 4.14.2 |
| certifi | — | 2024.12.14 | — | 2026.10.18 |
| fastapi | 0.115.6 | 0.115.6 | 0.133.0 | 0.133.0 |
| h11 | 0.14.0 | 0.14.0 | 0.16.0 | 0.16.0 |
| httpcore | — | 1.0.7 | — | 1.0.9 |
| idna | 3.10 | 3.10 | 3.15 | 3.15 |
| mako | 1.3.8 | 1.3.8 | 1.3.12 | 1.3.12 |
| pygments | — | 2.18.0 | — | 2.20.0 |
| pytest | — | 8.3.4 | — | 9.0.3 |
| python-dotenv | 1.0.1 | 1.0.1 | 1.2.2 | 1.2.2 |
| setuptools | 75.6.0 | 75.6.0 | 84.1.0 | 84.1.0 |
| sniffio | 1.3.1 | 1.3.1 | — | — |
| starlette | 0.41.3 | 0.41.3 | 1.3.1 | 1.3.1 |
| typing-inspection | 0.4.0 | 0.4.0 | 0.4.2 | 0.4.2 |

Fresh CPython 3.12.16 wheel installations with `--require-hashes --only-binary=:all:`
and `pip check` succeeded for both locks. Recompiling temporary copies with
the [documented recipe](../../dependency-security.md) reproduced both files exactly.
The full isolated suite (`python -m pytest -p no:cacheprovider -o addopts= -q -rsf --tb=short`)
returned **141 passed, 0 failed, 96 skipped** and one Starlette TestClient
deprecation warning. PostgreSQL-dependent tests including mixed-service tests
accounted for 95 skips. One additional test required Redis. No live services
were exercised. The earlier 590-pass suite belongs to a different source tree.

Both clean installations exclude PyJWT, cryptography, CFFI and pycparser.
The earlier feature worktree's WorkOS and session encryption checks are outside
this branch's application scope.

### SHA-256 of isolated PR inputs

```text
77d642201b57d7070574d449c27ca3ec300f7be0a816e939cb8e0f8ae959e219  origin/main requirements-runtime.lock
d0bd5d00fe0c564e09e24416b57e3ed855b512470f75af79174767b24ab8abd4  origin/main requirements.lock
9809c7f7f37a9a3b4f1c22ec45b29d5120ea0e1ac376c142cbfcfebaf3e237c8  candidate requirements-runtime.lock
e73f0ddcbf9e102852aaa099bff0dd9d8340205635004709fd76c53e19836424  candidate requirements.lock
```

## Historical comparison from the earlier feature worktree

The following before-reports, package paths, advisory multiplicities and
resolver notes refer to the earlier feature baseline. They include additional
authentication dependencies. Use the isolated PR comparison above for review
against main. The feature reports and hashes below predate dependency pruning.

| Input | Original JSON / exit | Regenerated JSON / exit |
| --- | --- | --- |
| Runtime | [65 rows, 41 IDs, 10 packages](before-requirements-runtime.lock.json) / 1 | [36 packages, zero findings](feature-after-requirements-runtime.lock.json) / 0 |
| Full | [69 rows, 43 IDs, 12 packages](before-requirements.lock.json) / 1 | [42 packages, zero findings](feature-after-requirements.lock.json) / 0 |

Command per file and snapshot, with no advisory exclusions:

```sh
pip-audit --strict --disable-pip --no-deps -r "$lock" -f json -o "$snapshot-$lock.json"
```

### Package paths

All affected versions matched the original installed environment. Both means
present in runtime and full locks. Graph reachability does not establish that
a vulnerable operation is exposed to a request. For example, operator tokens
use asymmetric algorithms and session encryption uses Fernet, independently
of the advisories about symmetric JWT keys and PKCS#7.

| Package | Installed and locked → new | Scope | Dependency path |
| --- | --- | --- | --- |
| anyio | 4.7.0 → 4.14.2 | Both | FastAPI/Starlette and HTTPX |
| certifi | 2024.12.14 → 2026.10.18 | Both | HTTPX → HTTP Core |
| cryptography | 44.0.0 → 50.0.0 | Both | Direct, session encryption and PyJWT |
| h11 | 0.14.0 → 0.16.0 | Both | Uvicorn and HTTP Core |
| idna | 3.10 → 3.15 | Both | HTTPX and AnyIO |
| mako | 1.3.8 → 1.3.12 | Both | Alembic templates |
| pygments | 2.18.0 → 2.20.0 | Dev only | Dev lock only before, pytest 9 requires it now |
| pytest | 8.3.4 → 9.0.3 | Dev only | Direct development runner |
| python-dotenv | 1.0.1 → 1.2.2 | Both | Pydantic Settings and Uvicorn standard |
| pyjwt | 2.10.1 → 2.15.0 | Both | Direct, WorkOS JWT and JWKS |
| setuptools | 75.6.0 → 84.1.0 | Both | Build backend present in both locks, no request path identified |
| starlette | 0.41.3 → 1.3.1 | Both | FastAPI and direct web imports |

### Advisory-by-advisory inventory

Each row links to the corresponding OSV record. Ranges use PyPI ecosystem
events. An omitted lower limit means OSV starts at zero. R/F counts are
original runtime/full scanner occurrences. Fixed is the advisory threshold,
while the package table gives the actual selected pin across all advisories.

| Package | Advisory | Affected | Fixed | R/F | Impact |
| --- | --- | --- | --- | --- | --- |
| anyio | [CVE-2026-63374](https://osv.dev/vulnerability/PYSEC-2026-4025) | &lt;4.14.2 | 4.14.2 | 1/1 | TLS host normalization can select the wrong certificate identity |
| anyio | [CVE-2026-64847](https://osv.dev/vulnerability/PYSEC-2026-4024) | &lt;4.14.2 | 4.14.2 | 1/1 | Process pool can hang on undrained standard error |
| certifi | [CVE-2026-144304](https://osv.dev/vulnerability/PYSEC-2026-4320) | ≥2019.03.09, &lt;2026.10.18 | 2026.10.18 | 2/2 | Compromised emSign intermediates remain trusted via bundled roots |
| cryptography | [CVE-2024-12797](https://osv.dev/vulnerability/PYSEC-2026-1284) | ≥42.0.0, &lt;44.0.1 | 44.0.1 | 2/2 | OpenSSL flaw in binary wheels |
| cryptography | [CVE-2026-26007](https://osv.dev/vulnerability/PYSEC-2026-2141) | &lt;46.0.5 | 46.0.5 | 2/2 | Elliptic curve public key subgroup validation missing |
| cryptography | [CVE-2026-34073](https://osv.dev/vulnerability/PYSEC-2026-35) | &lt;46.0.6 | 46.0.6 | 2/2 | DNS constraints omit the peer name |
| cryptography | [CVE-2026-69247](https://osv.dev/vulnerability/PYSEC-2026-3552) | ≥44.0.0, &lt;50.0.0 | 50.0.0 | 2/2 | PKCS#7 envelope decryption leaks distinguishable errors |
| cryptography | [CVE-2026-69249](https://osv.dev/vulnerability/PYSEC-2026-3553) | &lt;49.0.0 | 49.0.0 | 2/2 | Repeated intermediate certificates cause excessive path search |
| cryptography | [CVE-2026-69248](https://osv.dev/vulnerability/PYSEC-2026-3554) | &lt;49.0.0 | 49.0.0 | 1/1 | Wildcard DNS validation can evade certificate constraints |
| cryptography | [GHSA-537c-gmf6-5ccf](https://osv.dev/vulnerability/GHSA-537c-gmf6-5ccf) | ≥0.5.0, &lt;48.0.1 | 48.0.1 | 1/1 | Another bundled OpenSSL vulnerability in wheels |
| h11 | [CVE-2025-43859](https://osv.dev/vulnerability/PYSEC-2026-348) | &lt;0.16.0 | 0.16.0 | 2/2 | Ambiguous chunked bodies can cause HTTP request desynchronization |
| idna | [CVE-2026-45409](https://osv.dev/vulnerability/PYSEC-2026-215) | &lt;3.15 | 3.15 | 2/2 | Expensive Unicode checks can exhaust CPU |
| mako | [CVE-2026-44307](https://osv.dev/vulnerability/PYSEC-2026-2617) | &lt;1.3.12 | 1.3.12 | 2/2 | Windows template lookup permits path traversal |
| pygments | [CVE-2026-4539](https://osv.dev/vulnerability/PYSEC-2026-2987) | &lt;2.20.0 | 2.20.0 | 0/2 | GUID matching regular expression can exhaust CPU |
| pytest | [CVE-2025-71176](https://osv.dev/vulnerability/PYSEC-2026-1845) | &lt;9.0.3 | 9.0.3 | 0/2 | Unsafe temporary directory handling |
| python-dotenv | [CVE-2026-28684](https://osv.dev/vulnerability/PYSEC-2026-2270) | &lt;1.2.2 | 1.2.2 | 2/2 | Environment file editing follows symlinks |
| pyjwt | [CVE-2026-32597](https://osv.dev/vulnerability/PYSEC-2026-120) | &lt;2.12.0 | 2.12.0 | 2/2 | Critical JOSE extensions can be ignored |
| pyjwt | [CVE-2025-45768](https://osv.dev/vulnerability/PYSEC-2025-183) | ≤2.10.1 | None listed | 1/1 | Disputed weak caller-selected key length |
| pyjwt | [CVE-2026-48526](https://osv.dev/vulnerability/PYSEC-2026-179) | &lt;2.13.0 | 2.13.0 | 2/2 | Public JWK can be misused as a symmetric key |
| pyjwt | [CVE-2026-48522](https://osv.dev/vulnerability/PYSEC-2026-175) | &lt;2.13.0 | 2.13.0 | 1/1 | JWKS retrieval accepts unintended URL schemes |
| pyjwt | [CVE-2026-48524](https://osv.dev/vulnerability/PYSEC-2026-177) | &lt;2.13.0 | 2.13.0 | 2/2 | Unknown key IDs can amplify provider requests |
| pyjwt | [CVE-2026-48525](https://osv.dev/vulnerability/PYSEC-2026-178) | ≥2.8.0, &lt;2.13.0 | 2.13.0 | 2/2 | Detached payload decoding can occur before verification |
| pyjwt | [CVE-2026-48523](https://osv.dev/vulnerability/PYSEC-2026-176) | ≥2.9.0, &lt;2.13.0* | 2.13.0* | 2/2 | JWK algorithm and caller allowlist can diverge |
| pyjwt | [CVE-2026-102268](https://osv.dev/vulnerability/PYSEC-2026-4145) | &lt;2.14.0 | 2.14.0 | 1/1 | PEM whitespace variants bypass symmetric key checks |
| pyjwt | [CVE-2026-102271](https://osv.dev/vulnerability/PYSEC-2026-4149) | ≥2.4.0, &lt;2.14.0 | 2.14.0 | 1/1 | DER public keys accepted for HMAC |
| pyjwt | [CVE-2026-102274](https://osv.dev/vulnerability/PYSEC-2026-4152) | ≥2.9.0, &lt;2.14.0 | 2.14.0 | 1/1 | Malformed RSA key can invalidate the entire key set |
| pyjwt | [CVE-2026-102267](https://osv.dev/vulnerability/PYSEC-2026-4144) | &lt;2.14.0 | 2.14.0 | 1/1 | Unrestricted redirects during key retrieval |
| pyjwt | [CVE-2026-102270](https://osv.dev/vulnerability/PYSEC-2026-4148) | &lt;2.14.0 | 2.14.0 | 1/1 | Expensive PEM detection regular expression |
| pyjwt | [CVE-2026-101917](https://osv.dev/vulnerability/PYSEC-2026-4140) | &lt;2.14.0 | 2.14.0 | 1/1 | Remaining unknown-key refresh amplification |
| pyjwt | [CVE-2026-101918](https://osv.dev/vulnerability/PYSEC-2026-4141) | ≥2.0.0a1, &lt;2.15.0 | 2.15.0 | 1/1 | Deep JSON recursion before verification |
| pyjwt | [CVE-2026-102269](https://osv.dev/vulnerability/PYSEC-2026-4147) | &lt;2.14.0 | 2.14.0 | 1/1 | Alternate signature encodings bypass raw-token denylists |
| pyjwt | [CVE-2026-102275](https://osv.dev/vulnerability/PYSEC-2026-4183) | ≥2.1.0, &lt;2.15.0 | 2.15.0 | 1/1 | Private OKP key fields need consistency checks |
| pyjwt | [GHSA-pxh4-856f-4h89](https://osv.dev/vulnerability/GHSA-pxh4-856f-4h89) | &lt;2.14.0 | 2.14.0 | 1/1 | Empty symmetric JWK accepted |
| setuptools | [CVE-2025-47273](https://osv.dev/vulnerability/PYSEC-2025-49) | &lt;78.1.1 | 78.1.1 | 2/2 | Package download path traversal |
| setuptools | [CVE-2026-59890](https://osv.dev/vulnerability/PYSEC-2026-3447) | &lt;83.0.0 | 83.0.0 | 2/2 | Unicode normalization mismatch can include excluded source files |
| setuptools | [GHSA-xmj3-9gf7-h52w](https://osv.dev/vulnerability/GHSA-xmj3-9gf7-h52w) | ≥38.2.2, &lt;84.1.0 | 84.1.0 | 1/1 | Windows legacy wheel extraction can escape target directory |
| starlette | [CVE-2025-54121](https://osv.dev/vulnerability/PYSEC-2026-1941) | &lt;0.47.2 | 0.47.2 | 2/2 | Large multipart uploads can block processing |
| starlette | [CVE-2025-62727](https://osv.dev/vulnerability/PYSEC-2026-1942) | ≥0.39.0, &lt;0.49.1 | 0.49.1 | 2/2 | Range merging uses excessive CPU |
| starlette | [CVE-2026-48710](https://osv.dev/vulnerability/PYSEC-2026-161) | &lt;1.0.1 | 1.0.1 | 2/2 | Host header handling can change URL path interpretation |
| starlette | [CVE-2026-48818](https://osv.dev/vulnerability/PYSEC-2026-2281) | &lt;1.1.0 | 1.1.0 | 2/2 | Windows static path resolution can initiate outbound requests |
| starlette | [CVE-2026-48817](https://osv.dev/vulnerability/PYSEC-2026-2280) | &lt;1.1.0 | 1.1.0 | 2/2 | Method dispatch can reach unintended attributes |
| starlette | [CVE-2026-54283](https://osv.dev/vulnerability/PYSEC-2026-249) | ≥0.4.1, &lt;1.3.1 | 1.3.1 | 2/2 | URL-encoded forms bypass form resource limits |
| starlette | [CVE-2026-54282](https://osv.dev/vulnerability/PYSEC-2026-248) | &lt;1.3.0 | 1.3.0 | 2/2 | Malformed request paths change reconstructed URL authority |

\* CVE-2026-48523 has conflicting boundaries. PYSEC reports 2.12.1,
[GHSA-jq35-7prp-9v3f](https://osv.dev/vulnerability/GHSA-jq35-7prp-9v3f)
reports 2.13.0. Use the later threshold. CVE-2025-45768 has no published
fixed version in this feed. OSV ends its disputed range at 2.10.1 and
the 2.15.0 scan returned no match. No advisory was suppressed.

### Resolver changes and limits

- FastAPI 0.115.6 → 0.133.0 removes the Starlette ceiling still present in
  0.132.1. This adds annotated-doc 0.0.2 and updates typing-inspection
  0.4.0 → 0.4.2. The test client warns that its HTTPX adapter is deprecated.
- HTTP Core 1.0.7 → 1.0.9 permits h11 0.16.0. HTTPX stays on 0.28.1.
  sniffio 1.3.1 drops from the resolved graph with the new AnyIO.
- Cryptography 50 requires CFFI 2.0.0 on CPython, up from 1.17.1 in the locks.
  The old local environment differed on CFFI (2.1.1) and pycparser (3.12
  versus locked 2.22). Use a clean installation.
- Both locks keep greenlet 3.1.1 for Linux even when compiled on Apple Silicon.
  No changes to Pydantic, SQLAlchemy, Alembic, Redis or application logic.
- Results concern the pinned Python dependency graph at scan time. They do
  not cover the container OS, live services or undisclosed vulnerabilities.

### SHA-256 of audited input files

```text
7d50df6192924722bafacaeb3ad78c9eed4180835a8f260ec9fc41c9d457f9d7 before requirements-runtime.lock
c57c0f9fb839ae545a73e9677135dc2e8009432059661019e52683b3dee87c4e after requirements-runtime.lock
cd074b7659003b174ccfd0b1477f4f1742a4a20d0a1bce6885622e7dbe3010f5 before requirements.lock
5bb6c346d25b297811e7fbcc4f8d02241dfbfd9ebc13170c592151b8b4d7d7ed after requirements.lock
```
