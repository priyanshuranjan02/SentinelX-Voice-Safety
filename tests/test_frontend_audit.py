"""Execute the workflow's Bash step with isolated manifests and no network."""

from pathlib import Path
import subprocess

import pytest
import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/security.yml"


@pytest.mark.parametrize(
    "package,lock,audit_exit,expected_exit,annotation",
    [
        pytest.param(False, False, 0, 0, "::notice::", id="neither"),
        pytest.param(True, True, 0, 0, "", id="both"),
        pytest.param(True, False, 0, 1, "::error::", id="package-only"),
        pytest.param(False, True, 0, 1, "::error::", id="lock-only"),
        pytest.param(True, True, 7, 7, "", id="audit-failure"),
    ],
)
def test_frontend_audit(tmp_path, package, lock, audit_exit, expected_exit, annotation):
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["frontend"]["steps"]
    (step,) = [s for s in steps if "run" in s]
    assert "working-directory" not in step
    frontend = tmp_path / "frontend"
    if package or lock:
        frontend.mkdir()
    if package:
        (frontend / "package.json").touch()
    if lock:
        (frontend / "package-lock.json").touch()

    stubs = """
    node() { [[ $1 == --version ]]; }
    npm() {
        [[ "$PWD" == "$ROOT/frontend" ]] || return 91
        echo "$*" >> "$ROOT/calls"
        if [[ $1 == audit ]]; then return "$AUDIT_EXIT"; fi
    }
    """
    result = subprocess.run(
        ["bash", "-e", "-c", stubs + step["run"]],
        cwd=tmp_path,
        env={"ROOT": str(tmp_path), "AUDIT_EXIT": str(audit_exit), "PATH": "/nonexistent"},
        executable="/bin/bash",
        capture_output=True,
        text=True,
    )
    assert result.returncode == expected_exit, result.stderr
    calls = tmp_path / "calls"
    if annotation:
        assert result.stdout.startswith(annotation)
        assert not calls.exists()
    else:
        assert calls.read_text().splitlines() == [
            "--version",
            "ci --ignore-scripts --no-audit --registry=https://registry.npmjs.org",
            "audit --audit-level=high --ignore-scripts --registry=https://registry.npmjs.org",
        ]
