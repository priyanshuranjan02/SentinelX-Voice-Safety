"""Build an isolated Compose runtime and run the deterministic sample evaluation."""

from __future__ import annotations

import json
import secrets
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = ("-f", "docker-compose.yml", "-f", "scripts/task012/compose.override.yml")
TOTAL_BUDGET_SECONDS = 180


def unused_local_ports(count: int) -> list[int]:
    sockets: list[socket.socket] = []
    try:
        for _ in range(count):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return [int(sock.getsockname()[1]) for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def run_compose(
    project: str, env: dict[str, str], args: list[str], deadline: float,
    *, stdin_text: str | None = None,
) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("submission demo exceeded its 180-second execution budget")
    subprocess.run(
        ["docker", "compose", "-p", project, *COMPOSE_FILES, *args],
        cwd=ROOT,
        env=env,
        input=stdin_text,
        text=stdin_text is not None,
        check=True,
        timeout=remaining,
    )


def wait_for_api(port: int, deadline: float) -> None:
    url = f"http://127.0.0.1:{port}/health/ready"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError, OSError):
            time.sleep(0.5)
    raise TimeoutError("SentinelX API did not become ready within the demo time budget")


def main() -> int:
    started = time.monotonic()
    started_at_utc = datetime.now(timezone.utc)
    deadline = started + TOTAL_BUDGET_SECONDS
    project = f"sentinelx-submit-{uuid.uuid4().hex[:12]}"
    available_ports = unused_local_ports(3)
    ports = {
        "TASK012_API_PORT": str(available_ports[0]),
        "TASK012_POSTGRES_PORT": str(available_ports[1]),
        "TASK012_REDIS_PORT": str(available_ports[2]),
    }
    env = os.environ.copy()
    env.update(ports)
    env["APP_ENV"] = "development"
    env["POSTGRES_ADMIN_USER"] = "sentinelx_admin"
    env["POSTGRES_PASSWORD"] = secrets.token_hex(32)
    role_passwords = {
        role: secrets.token_hex(32)
        for role in (
            "sentinelx_migrator", "sentinelx_runtime", "sentinelx_api", "sentinelx_provisioner",
            "sentinelx_credential_issuer", "sentinelx_policy_admin", "sentinelx_risk_admin",
        )
    }
    env["TASK012_CREDENTIAL_PEPPER"] = secrets.token_hex(32)
    for role, password in role_passwords.items():
        url = f"postgresql+psycopg://{role}:{password}@postgres:5432/sentinelx_test"
        if role == "sentinelx_migrator":
            env["TASK012_MIGRATION_DATABASE_URL"] = url
        elif role == "sentinelx_runtime":
            env["TASK012_RUNTIME_DATABASE_URL"] = url
            env["TASK012_DATABASE_URL"] = (
                f"postgresql+psycopg://{role}:{password}@127.0.0.1:"
                f"{ports['TASK012_POSTGRES_PORT']}/sentinelx_test"
            )
        elif role == "sentinelx_api":
            env["TASK012_API_DATABASE_URL"] = url
            # The base Compose file's API anchor is interpolated before the
            # Task 012 override replaces DATABASE_URL; keep that value valid too.
            env["API_DATABASE_URL"] = url
        elif role == "sentinelx_credential_issuer":
            env["TASK012_CREDENTIAL_ISSUER_DATABASE_URL"] = url
        elif role == "sentinelx_policy_admin":
            env["TASK012_POLICY_ADMIN_DATABASE_URL"] = url
    env["TASK012_COMPOSE_PROJECT"] = project
    env["TASK012_DISPOSABLE_TARGET"] = "sentinelx_test"
    env["TASK012_API_URL"] = f"http://127.0.0.1:{ports['TASK012_API_PORT']}"
    env["TASK012_REDIS_URL"] = f"redis://127.0.0.1:{ports['TASK012_REDIS_PORT']}/15"
    generated_env = not (ROOT / ".env").exists()
    if generated_env:
        (ROOT / ".env").write_bytes((ROOT / ".env.example").read_bytes())

    result = 1
    error_message: str | None = None
    try:
        run_compose(project, env, ["up", "-d", "--wait", "postgres"], deadline)
        run_compose(
            project,
            env,
            [
                "exec", "-T", "postgres", "psql", "--single-transaction", "-U", env["POSTGRES_ADMIN_USER"],
                "-d", "sentinelx_test", "-v", "database_name=sentinelx_test",
                "-v", "ON_ERROR_STOP=1", "-f", "/sentinelx/scripts/postgres-create-roles.sql",
            ],
            deadline,
        )
        password_sql = "\n".join(
            f"ALTER ROLE {role} PASSWORD '{password}';"
            for role, password in role_passwords.items()
        )
        run_compose(
            project,
            env,
            ["exec", "-T", "postgres", "psql", "-U", env["POSTGRES_ADMIN_USER"],
             "-d", "sentinelx_test", "-v", "ON_ERROR_STOP=1"],
            deadline,
            stdin_text=password_sql,
        )
        run_compose(project, env, ["run", "--rm", "migrate"], deadline)
        for grant_script in (
            "postgres-grant-runtime.sql",
            "postgres-grant-api.sql",
            "postgres-grant-provisioning.sql",
            "postgres-grant-credential-issuer.sql",
            "postgres-grant-policy-admin.sql",
            "postgres-grant-risk-admin.sql",
        ):
            run_compose(
                project,
                env,
                [
                    "exec", "-T", "postgres", "psql", "--single-transaction", "-U", env["POSTGRES_ADMIN_USER"],
                    "-d", "sentinelx_test", "-v", "database_name=sentinelx_test",
                    "-v", "ON_ERROR_STOP=1", "-f", f"/sentinelx/scripts/{grant_script}",
                ],
                deadline,
            )
        run_compose(
            project,
            env,
            ["up", "--build", "-d", "--wait", "api", "outbox-publisher", "event-consumer", "finding-projector", "risk-projector"],
            deadline,
        )
        wait_for_api(int(ports["TASK012_API_PORT"]), deadline)
        run_compose(project, env, ["run", "--rm", "demo"], deadline)
        result = 0
    except subprocess.TimeoutExpired as exc:
        error_message = f"submission demo timed out while running: {exc.cmd}"
    except subprocess.CalledProcessError as exc:
        error_message = f"submission demo command failed with exit code {exc.returncode}: {exc.cmd}"
    except (OSError, RuntimeError, TimeoutError) as exc:
        error_message = f"submission demo failed: {exc}"
    finally:
        # The unique project owns these containers, network and named volumes. Stop
        # without `down -v`, then remove only volumes carrying this unique project label.
        try:
            subprocess.run(
                ["docker", "compose", "-p", project, *COMPOSE_FILES, "down", "--remove-orphans", "--timeout", "10"],
                cwd=ROOT,
                env=env,
                check=False,
                timeout=15,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            volumes = subprocess.run(
                ["docker", "volume", "ls", "--filter", f"label=com.docker.compose.project={project}", "--quiet"],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout.split()
            if volumes:
                subprocess.run(["docker", "volume", "rm", *volumes], check=True, timeout=5)
        except (OSError, subprocess.SubprocessError) as exc:
            error_message = f"isolated Compose cleanup was incomplete: {exc}"
            result = 1
        if generated_env:
            (ROOT / ".env").unlink(missing_ok=True)
    finished_at_utc = datetime.now(timezone.utc)
    elapsed = time.monotonic() - started
    if elapsed > TOTAL_BUDGET_SECONDS:
        error_message = f"sample workflow and cleanup took {elapsed:.2f}s; required maximum is 180s"
        result = 1
    if error_message:
        print(error_message, file=sys.stderr)
    print(json.dumps({
        "status": "passed" if result == 0 else "failed",
        "started_at_utc": started_at_utc.isoformat().replace("+00:00", "Z"),
        "finished_at_utc": finished_at_utc.isoformat().replace("+00:00", "Z"),
        "duration_seconds": round(elapsed, 3),
        "budget_seconds": TOTAL_BUDGET_SECONDS,
        "project": project,
    }))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
