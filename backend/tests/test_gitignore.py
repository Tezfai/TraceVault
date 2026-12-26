"""Verify repository exclusions keep private planning docs, secrets, and raw traces out of Git."""

from __future__ import annotations

import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_repository_exclusions() -> None:
    private = {
        "ARCHITECTURE_GUIDE.md",
        "TECH_STACK.md",
        "PROJECT_INITIALIZATION.md",
        "AGENTS.md",
        "JOURNAL.md",
        "CODEX-JOURNAL.md",
        "DECISIONS.md",
        "INTEGRATIONS.md",
        "ROADMAP.md",
        "BENCHMARK_PLAN.md",
        "notes.md",
        "docs/notes.private.md",
        ".env",
        ".env.local",
        "backend/.env",
        "frontend/.env.production",
        "secrets/key.pem",
        "compose.override.yaml",
        ".local/cassettes/run.cassette.jsonl",
        "cassettes/local/sample.json",
        "cassettes/raw/capture.jsonl",
        "traces/run1.trace.jsonl",
        "capture.har",
        "benchmarks/results/unreviewed.json",
        "benchmarks/raw/trials.jsonl",
        "artifacts/diff.json",
        "pgdata/PG_VERSION",
        ".venv/pyvenv.cfg",
        "coverage.xml",
    }
    public = {
        "README.md",
        "ARCHITECTURE.md",
        "BENCHMARK.md",
        ".env.example",
        ".gitignore",
        ".gitattributes",
        ".github/workflows/ci.yml",
        "infra/docker-compose.yml",
        "infra/postgres/init/01_roles.sql",
        "backend/pyproject.toml",
        "backend/alembic.ini",
        "backend/uv.lock",
        "scripts/with_postgres.py",
    }
    output = subprocess.check_output(
        ["git", "check-ignore", "--no-index", "--", *sorted(private | public)],
        cwd=REPO_ROOT,
        text=True,
    )
    assert set(output.splitlines()) == private


def test_no_ignored_files_in_index() -> None:
    tracked = subprocess.check_output(
        ["git", "ls-files", "--cached", "--ignored", "--exclude-from=.gitignore"],
        cwd=REPO_ROOT,
        text=True,
    )
    assert not tracked, f"Ignored files found in Git index: {tracked}"
