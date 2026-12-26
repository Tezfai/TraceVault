"""Real PostgreSQL 17 integration tests verifying migrations, immutability, and crash-resume.

Executed via `python scripts/with_postgres.py uv run --locked pytest -m integration -v`.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from tracevault.api.app import create_app
from tracevault.config.settings import ExecutionMode, MockGatewayMode, TraceVaultSettings
from tracevault.db.session import DatabaseManager
from tracevault.gateway.cassette import verify_cassette_bundle
from tracevault.gateway.fingerprint import EntryType
from tracevault.gateway.mock_gateway import MockGateway
from tracevault.gateway.postgres_store import PostgresCassetteStore
from tracevault.runner.durable import DurableRunner, RunContext, RunStatus, StepType, workflow
from tracevault.runner.store import PostgresTraceStore

pytestmark = pytest.mark.integration


def _require_env(var_name: str) -> str:
    value = os.environ.get(var_name)
    if not value:
        pytest.skip(f"{var_name} not set; run via scripts/with_postgres.py")
    return value


async def test_postgres_durable_crash_resume_and_api_readiness() -> None:
    app_url = _require_env("DATABASE_URL")
    db = DatabaseManager(app_url)
    store = PostgresTraceStore(db)
    runner = DurableRunner(store)
    calls = {"step0": 0, "step1": 0}
    fail_step1 = {"flag": True}

    @workflow("pg_crash_resume_wf")
    async def wf(ctx: RunContext, inp: dict[str, Any]) -> dict[str, Any]:
        first = await ctx.step(
            "fetch_seed",
            lambda p: _bump(calls, "step0", {"val": p["x"] * 2}),
            {"x": inp["x"]},
            step_type=StepType.TOOL,
        )

        def _second(p: dict[str, Any]) -> dict[str, Any]:
            calls["step1"] += 1
            if fail_step1["flag"]:
                raise RuntimeError("transient postgres step failure")
            return {"final": p["val"] + 1, "ts": ctx.now().isoformat(), "id": str(ctx.uuid4())}

        second = await ctx.step("compute", _second, first, step_type=StepType.STATE)
        return dict(second)

    try:
        with pytest.raises(RuntimeError, match="transient postgres step failure"):
            await runner.run(
                wf,
                {"x": 21},
                seed=7,
                virtual_clock_start=datetime(2026, 1, 1, tzinfo=UTC),
                mode=ExecutionMode.RECORD,
            )

        runs = await store.list_runs()
        run_id = runs[0].id
        assert runs[0].status == RunStatus.FAILED_RETRYABLE.value
        assert calls == {"step0": 1, "step1": 1}

        fail_step1["flag"] = False
        resumed = await runner.resume(run_id, wf)
        assert resumed.status == RunStatus.COMPLETED.value
        assert resumed.final_output_json is not None
        assert resumed.final_output_json["final"] == 43
        # Step 0 must NOT re-execute on resume!
        assert calls == {"step0": 1, "step1": 2}

        settings = TraceVaultSettings(_env_file=None)
        app = create_app(settings=settings, store=store)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            ready = await client.get("/api/v1/health/ready")
            assert ready.status_code == 200
            assert ready.json()["database"] == "connected"

            verify = await client.get(f"/api/v1/runs/{run_id}/verify")
            assert verify.status_code == 200
            assert verify.json()["valid"] is True
            assert verify.json()["step_count"] == 3
    finally:
        await db.dispose()


async def test_postgres_enforces_append_only_trace_steps_and_role_separation() -> None:
    app_url = _require_env("DATABASE_URL")
    migrator_url = _require_env("DATABASE_MIGRATION_URL")
    readonly_url = _require_env("DATABASE_READONLY_URL")

    app_db = DatabaseManager(app_url)
    migrator_db = DatabaseManager(migrator_url)
    readonly_db = DatabaseManager(readonly_url)
    try:
        store = PostgresTraceStore(app_db)
        runner = DurableRunner(store)

        @workflow("immutability_wf")
        async def wf(ctx: RunContext, inp: dict[str, Any]) -> dict[str, Any]:
            out = await ctx.step("one", lambda p: {"ok": p["k"]}, inp)
            return dict(out)

        run = await runner.run(wf, {"k": "v"})
        steps = await store.list_steps(run.id)
        step_id = str(steps[0].id)

        # 1. tracevault_app MUST NOT be able to UPDATE or DELETE trace_steps (REVOKE + trigger).
        async with app_db.session() as session:
            with pytest.raises(DBAPIError):
                await session.execute(
                    text("UPDATE trace_steps SET status = 'TAMPERED' WHERE id = :id"),
                    {"id": step_id},
                )
            await session.rollback()

            with pytest.raises(DBAPIError):
                await session.execute(
                    text("DELETE FROM trace_steps WHERE id = :id"),
                    {"id": step_id},
                )
            await session.rollback()

        # 2. Even tracevault_migrator hits the BEFORE UPDATE OR DELETE trigger!
        async with migrator_db.session() as session:
            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(
                    text("UPDATE trace_steps SET status = 'TAMPERED' WHERE id = :id"),
                    {"id": step_id},
                )
            await session.rollback()

            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(
                    text("DELETE FROM trace_steps WHERE id = :id"),
                    {"id": step_id},
                )
            await session.rollback()

        # 3. tracevault_readonly can SELECT trace_steps but CANNOT INSERT.
        async with readonly_db.session() as session:
            count = (await session.execute(text("SELECT count(*) FROM trace_steps"))).scalar_one()
            assert count >= 1
            with pytest.raises(DBAPIError):
                await session.execute(
                    text(
                        "INSERT INTO workflows (id, name, adapter_type, config_hash) "
                        "VALUES (gen_random_uuid(), 'blocked', 'native', '0')"
                    )
                )
            await session.rollback()
    finally:
        await app_db.dispose()
        await migrator_db.dispose()
        await readonly_db.dispose()


async def test_postgres_cassettes_persistence_verify_and_append_only_immutability() -> None:
    app_url = _require_env("DATABASE_URL")
    migrator_url = _require_env("DATABASE_MIGRATION_URL")
    readonly_url = _require_env("DATABASE_READONLY_URL")

    app_db = DatabaseManager(app_url)
    migrator_db = DatabaseManager(migrator_url)
    readonly_db = DatabaseManager(readonly_url)
    signing_key = "pg-integration-cassette-signing-key-0123456789"
    try:
        gw = MockGateway(mode=MockGatewayMode.RECORD_ALL)
        await gw.handle_tool(
            EntryType.WIKIPEDIA,
            "wikipedia_summary",
            {"title": "Grace_Hopper"},
            live_fn=lambda _a: {"extract": "Pioneer of computer programming."},
        )
        bundle = gw.finalize_cassette("pg_wiki_cassette", signing_key=signing_key)

        cstore = PostgresCassetteStore(app_db)
        saved = await cstore.save_cassette(bundle)
        loaded = await cstore.get_cassette(saved.manifest.id)
        assert loaded is not None
        assert len(loaded.entries) == 1
        assert (
            verify_cassette_bundle(loaded, signing_key=signing_key, require_signature=True).valid
            is True
        )

        # Verify FastAPI /api/v1/cassettes/{id}/verify works against PostgreSQL 17.
        settings = TraceVaultSettings(
            _env_file=None,
            cassette_signing_key=SecretStr(signing_key),
        )
        app = create_app(
            settings=settings,
            store=PostgresTraceStore(app_db),
            cassette_store=cstore,
        )
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            verify_resp = await client.post(f"/api/v1/cassettes/{saved.manifest.id}/verify")
            assert verify_resp.status_code == 200
            assert verify_resp.json()["valid"] is True
            assert verify_resp.json()["signature_valid"] is True

        cid = str(saved.manifest.id)
        eid = str(saved.entries[0].id)

        # 1. tracevault_app cannot UPDATE or DELETE cassettes or cassette_entries.
        async with app_db.session() as session:
            for stmt in (
                "UPDATE cassettes SET name = 'tampered' WHERE id = :id",
                "DELETE FROM cassettes WHERE id = :id",
            ):
                with pytest.raises(DBAPIError):
                    await session.execute(text(stmt), {"id": cid})
                await session.rollback()

            for stmt in (
                "UPDATE cassette_entries SET recorded_latency_ms = 999 WHERE id = :id",
                "DELETE FROM cassette_entries WHERE id = :id",
            ):
                with pytest.raises(DBAPIError):
                    await session.execute(text(stmt), {"id": eid})
                await session.rollback()

        # 2. Even tracevault_migrator hits BEFORE UPDATE OR DELETE triggers.
        async with migrator_db.session() as session:
            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(
                    text("UPDATE cassette_entries SET recorded_latency_ms = 999 WHERE id = :id"),
                    {"id": eid},
                )
            await session.rollback()

            with pytest.raises(DBAPIError, match="append-only"):
                await session.execute(
                    text("DELETE FROM cassettes WHERE id = :id"),
                    {"id": cid},
                )
            await session.rollback()

        # 3. tracevault_readonly can SELECT cassettes and cassette_entries.
        async with readonly_db.session() as session:
            c_count = (await session.execute(text("SELECT count(*) FROM cassettes"))).scalar_one()
            e_count = (
                await session.execute(text("SELECT count(*) FROM cassette_entries"))
            ).scalar_one()
            assert c_count >= 1
            assert e_count >= 1
    finally:
        await app_db.dispose()
        await migrator_db.dispose()
        await readonly_db.dispose()


def _bump(counter: dict[str, int], key: str, value: dict[str, Any]) -> dict[str, Any]:
    counter[key] += 1
    return value
