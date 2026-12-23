# Dependency and image review

The isolated dependency branch at base `1cc4226` has no security workflow
or Dependabot configuration. The following CI policy depends on the separate
security workflow change. Confirm it is present on the PR revision and obtain
a successful run before release. Local scans are documented below.

The intended security workflow runs on pull requests, pushes
to main and develop, Mondays at 04:23 UTC and manual dispatch. Use hosted
ephemeral runners with read-only contents permission. No environment secrets,
registry login, publishing, privileged PR trigger or persisted checkout token
is needed. Require all jobs in branch protection before release.

| Check | Inputs and blocking threshold |
| --- | --- |
| [pip-audit](https://github.com/pypa/pip-audit) 2.10.1 | Each pinned Python lock independently. Every known advisory fails, including ones without a severity rating. Strict mode fails incomplete collection. No application install or resolution. |
| [npm audit](https://docs.npmjs.com/cli/v11/commands/npm-audit/) | Frontend package-lock including development dependencies. High and critical fail. CI logs Node and npm versions. |
| [Anchore scan-action](https://github.com/anchore/scan-action) 7.4.3 with Grype 0.124.0 | Locally built application Dockerfile image including base OS. High and critical fail even without a fix. |

Scanner errors also fail the job. The image job builds the root Dockerfile,
scans the runner's local image by Docker image ID and requests 30 days of
artifact retention for `image.txt` and `grype.json`, including on threshold
failures. A scanner error can leave only metadata and the job log. A missing
or invalid report blocks sign-off. Archive the report and logs before expiry.
The local image ID identifies the image configuration. Record the registry
manifest digest separately and verify its target-platform configuration
matches the scanned ID before promotion. On disclosure, identify affected
versions and reachable code, assign an owner, prioritize critical/high exposure,
patch and rerun tests and scans. Document mitigations and a review expiry for
any unresolved exposure. Do not silently suppress advisories.

[Dependabot](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference)
should check Python, frontend npm, Dockerfile and Actions weekly. Review changelogs,
artifact origin, transitive and lock changes and regression results before merge.
Verify action commit SHAs against upstream releases on updates. Review Compose
tags and scanner CLI pins manually each week. Keep pyproject and both custom
Python locks synchronized. Check the full resolved dependency graph in a clean
Python 3.12 environment. The scanner trusts the supplied lists for completeness.

## Python lock regeneration

The [Python audit inventory](security/python-audit/README.md) records the
remediation and scanner JSON. Both locks include SHA-256 hashes. Use
[pip-tools](https://pip-tools.readthedocs.io/en/latest/) 7.7.0 with pip 26.3
in an isolated CPython 3.12 environment. From the repository root, retain
existing lockfiles as resolver preferences. Use only the official PyPI index.

```sh
export PIP_CONFIG_FILE=/dev/null PIP_INDEX_URL=https://pypi.org/simple
unset PIP_EXTRA_INDEX_URL PIP_TRUSTED_HOST
python - <<'PYTHON'
from pathlib import Path
import subprocess
import tomllib

spec = tomllib.loads(Path("pyproject.toml").read_text())
base = spec["build-system"]["requires"] + spec["project"]["dependencies"]
for name, extra in [("requirements-runtime", []),
                    ("requirements", spec["project"]["optional-dependencies"]["dev"])]:
    subprocess.run([
        "pip-compile", "--allow-unsafe", "--strip-extras", "--generate-hashes",
        "--no-header", "--no-annotate", "--no-emit-index-url",
        "-o", name + ".lock", "-"
    ], input="\n".join(base + extra) + "\n", text=True, check=True)
PYTHON
```

Use targeted `-P package==version` arguments when raising transitive pins.
The setuptools build requirement is included explicitly in both inputs.
Review each diff and verify each lock in its own fresh environment using
[pip hash checking](https://pip.pypa.io/en/stable/topics/secure-installs/)
with `python -m pip install --require-hashes --only-binary=:all: -r LOCKFILE`
and `python -m pip check`. Check wheel availability for each deployment target.
Use `npm ci` with reviewed lockfile integrity values for frontend builds.

## Images

Local image tags can move. For release, resolve and review upstream
[image digests](https://docs.docker.com/build/building/best-practices/)
for the Python base, PostgreSQL and Redis per target architecture. Verify
publisher signatures and provenance, pin reviewed digests in the release build,
scan each deployed image, retain the SBOM and build attestation tied to the
source commit, and promote the exact scanned digest. The planned CI job scans the
application image only. Rebuild and rescan for newly disclosed base-image issues.
