"""Run a command against a disposable, isolated PostgreSQL 17 instance.

Generates ephemeral passwords per invocation, starts infra/docker-compose.yml
with a unique Compose project name, runs Alembic migrations with the migrator
role, injects least-privilege DATABASE_URL / DATABASE_MIGRATION_URL /
DATABASE_READONLY_URL into the child process, and removes all containers on exit.
"""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILE = REPO_ROOT / "infra" / "docker-compose.yml"
BACKEND_DIR = REPO_ROOT / "backend"


def _require_executable(name: str) -> str:
    resolved = shutil.which(name)
    if resolved is None:
        raise RuntimeError(f"Required executable '{name}' not found on PATH")
    return resolved


def _compose(project: str, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    docker_bin = _require_executable("docker")
    return subprocess.run(  # noqa: S603
        [docker_bin, "compose", "-f", str(COMPOSE_FILE), "-p", project, *args],
        cwd=REPO_ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _wait_for_port_and_health(project: str, env: dict[str, str], timeout_s: float = 45.0) -> int:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ps = _compose(project, env, "ps", "--format", "{{.Health}}", "postgres")
        if ps.returncode == 0 and ps.stdout.strip() == "healthy":
            port_res = _compose(project, env, "port", "postgres", "5432")
            if port_res.returncode == 0 and ":" in port_res.stdout:
                return int(port_res.stdout.strip().rsplit(":", 1)[-1])
        time.sleep(0.5)
    logs = _compose(project, env, "logs", "--tail", "40", "postgres")
    raise RuntimeError(
        f"Disposable PostgreSQL did not become healthy within {timeout_s}s.\n"
        f"{logs.stdout}\n{logs.stderr}"
    )


def _build_url(user: str, password: str, port: int) -> str:
    quoted_pw = urllib.parse.quote_plus(password)
    return f"postgresql+asyncpg://{user}:{quoted_pw}@127.0.0.1:{port}/tracevault"


def main(argv: list[str]) -> int:
    if not argv:
        sys.stderr.write("Usage: python scripts/with_postgres.py <command> [args...]\n")
        return 2

    uv_bin = _require_executable("uv")
    project = f"tracevault-pg-{secrets.token_hex(4)}"
    admin_pw = secrets.token_hex(24)
    migrator_pw = secrets.token_hex(24)
    app_pw = secrets.token_hex(24)
    readonly_pw = secrets.token_hex(24)

    compose_env = os.environ.copy()
    compose_env.update(
        {
            "TRACEVAULT_PG_ADMIN_PASSWORD": admin_pw,
            "TRACEVAULT_PG_MIGRATOR_PASSWORD": migrator_pw,
            "TRACEVAULT_PG_APP_PASSWORD": app_pw,
            "TRACEVAULT_PG_READONLY_PASSWORD": readonly_pw,
            "TRACEVAULT_PG_PORT": "",
        }
    )

    up = _compose(project, compose_env, "up", "-d", "--wait")
    if up.returncode != 0:
        sys.stderr.write(f"Failed to start disposable PostgreSQL:\n{up.stdout}\n{up.stderr}\n")
        _compose(project, compose_env, "down", "-v", "--remove-orphans")
        return 1

    try:
        host_port = _wait_for_port_and_health(project, compose_env)
        child_env = os.environ.copy()
        child_env["DATABASE_URL"] = _build_url("tracevault_app", app_pw, host_port)
        child_env["DATABASE_MIGRATION_URL"] = _build_url(
            "tracevault_migrator", migrator_pw, host_port
        )
        child_env["DATABASE_READONLY_URL"] = _build_url(
            "tracevault_readonly", readonly_pw, host_port
        )

        # Apply Alembic migrations with the elevated migrator role before running target command.
        migrate = subprocess.run(  # noqa: S603
            [uv_bin, "run", "--locked", "alembic", "upgrade", "head"],
            cwd=BACKEND_DIR,
            env=child_env,
            check=False,
        )
        if migrate.returncode != 0:
            sys.stderr.write("Alembic migration failed on disposable PostgreSQL.\n")
            return migrate.returncode

        result = subprocess.run(argv, cwd=BACKEND_DIR, env=child_env, check=False)  # noqa: S603
        return result.returncode
    finally:
        _compose(project, compose_env, "down", "-v", "--remove-orphans")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
