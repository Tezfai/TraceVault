"""Unit tests for DurableRunner, crash-resume, hash-chain verification, and FastAPI routes."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from tracevault.api.app import create_app
from tracevault.config.settings import ExecutionMode, TraceVaultSettings
from tracevault.redaction.redactor import REDACTED_PLACEHOLDER
from tracevault.runner.durable import (
    DurableRunner,
    RunContext,
    RunStatus,
    StepMetadata,
    StepStatus,
    StepTimeoutError,
    StepType,
    workflow,
)
from tracevault.runner.store import InMemoryTraceStore, TraceStepRecord, verify_step_chain


async def test_durable_runner_crash_resume_executes_committed_prefix_once() -> None:
    store = InMemoryTraceStore()
    runner = DurableRunner(store)
    call_counts = {"fetch": 0, "analyze": 0, "finalize": 0}
    should_crash = {"analyze": True}

    @workflow("research_pipeline")
    async def research_wf(ctx: RunContext, inp: dict[str, Any]) -> dict[str, Any]:
        doc = await ctx.step(
            "wiki_fetch",
            lambda p: _inc_and_return(call_counts, "fetch", {"text": f"Bio of {p['topic']}"}),
            {"topic": inp["topic"], "ts": ctx.now().isoformat()},
            step_type=StepType.TOOL,
            metadata=StepMetadata(latency_ms=12),
        )

        def _analyze(p: dict[str, Any]) -> dict[str, Any]:
            call_counts["analyze"] += 1
            if should_crash["analyze"]:
                raise RuntimeError("Simulated worker crash mid-workflow")
            return {"summary": f"Summary({p['text']})", "rand": ctx.rng.randint(1, 1000)}

        analysis = await ctx.step(
            "llm_analyze",
            _analyze,
            {"text": doc["text"]},
            step_type=StepType.LLM,
            metadata=StepMetadata(model_id="mock-v1", tokens_in=40, tokens_out=15, latency_ms=25),
        )

        final_id = str(ctx.uuid4())
        final = await ctx.step(
            "format_answer",
            lambda p: _inc_and_return(
                call_counts, "finalize", {"answer": p["summary"], "rand": p["rand"], "id": final_id}
            ),
            analysis,
            step_type=StepType.STATE,
            metadata=StepMetadata(latency_ms=3),
        )
        return dict(final)

    # First run crashes at step 1 after committing step 0.
    with pytest.raises(RuntimeError, match="Simulated worker crash"):
        await runner.run(
            research_wf,
            {"topic": "Ada Lovelace"},
            seed=42,
            virtual_clock_start=datetime(2026, 1, 1, tzinfo=UTC),
            mode=ExecutionMode.RECORD,
        )

    runs = await store.list_runs()
    assert len(runs) == 1
    crashed_run = runs[0]
    assert crashed_run.status == RunStatus.FAILED_RETRYABLE.value
    assert call_counts == {"fetch": 1, "analyze": 1, "finalize": 0}

    # Disable fault and resume the exact same run_id.
    should_crash["analyze"] = False
    resumed = await runner.resume(crashed_run.id, research_wf)
    assert resumed.status == RunStatus.COMPLETED.value
    # Step 0 ('fetch') MUST NOT have been re-executed!
    assert call_counts == {"fetch": 1, "analyze": 2, "finalize": 1}

    # Compare against an uninterrupted baseline run with the exact same seed & clock.
    baseline_store = InMemoryTraceStore()
    baseline_runner = DurableRunner(baseline_store)
    baseline = await baseline_runner.run(
        research_wf,
        {"topic": "Ada Lovelace"},
        seed=42,
        virtual_clock_start=datetime(2026, 1, 1, tzinfo=UTC),
        mode=ExecutionMode.RECORD,
    )
    assert resumed.final_output_json == baseline.final_output_json

    # Hash chain across both failed attempt and committed steps must verify cleanly.
    verification = await runner.verify_run(crashed_run.id)
    assert verification.valid is True
    assert verification.step_count == 4  # step0(ok), step1(fail), step1(ok), step2(ok)


def _inc_and_return(counter: dict[str, int], key: str, value: dict[str, Any]) -> dict[str, Any]:
    counter[key] += 1
    return value


async def test_pre_persistence_redaction_and_hash_chain_tamper_detection() -> None:
    store = InMemoryTraceStore()
    runner = DurableRunner(store)

    @workflow("secret_bearing_wf")
    async def wf(ctx: RunContext, inp: dict[str, Any]) -> dict[str, Any]:
        out = await ctx.step(
            "api_call",
            lambda _p: {"result": "ok", "leaked": "sk-proj-abcdefghijklmnopqrstuvwxyz123456"},
            {"authorization": "Bearer super-secret-token-value", "query": inp["q"]},
            step_type=StepType.HTTP,
        )
        return {"done": out["result"]}

    run = await runner.run(wf, {"q": "hello", "api_key": "secret-input-key"})
    assert run.input_json["api_key"] == REDACTED_PLACEHOLDER
    steps = await store.list_steps(run.id)
    assert len(steps) == 1
    assert steps[0].request_redacted_json["authorization"] == REDACTED_PLACEHOLDER
    assert "sk-proj-" not in str(steps[0].response_redacted_json)
    assert steps[0].redaction_count >= 2

    # Tamper with step_hash in a copied record and verify tamper detection fires.
    tampered = TraceStepRecord(
        **{**steps[0].__dict__, "step_hash": "f" * 64},
    )
    bad = verify_step_chain(run.id, [tampered])
    assert bad.valid is False
    assert bad.first_invalid_step_index == 0


async def test_max_steps_and_timeout_guardrails() -> None:
    store = InMemoryTraceStore()
    runner = DurableRunner(store, max_steps=2, step_timeout_ms=100)

    @workflow("loop_wf")
    async def loop_wf(ctx: RunContext, _inp: dict[str, Any]) -> dict[str, Any]:
        for i in range(5):
            await ctx.step("noop", lambda p: p, {"i": i})
        return {"ok": True}

    exceeded = await runner.run(loop_wf, {})
    assert exceeded.status == RunStatus.FAILED_TERMINAL.value
    assert exceeded.error_message is not None
    assert "max_steps" in exceeded.error_message

    @workflow("slow_wf")
    async def slow_wf(ctx: RunContext, _inp: dict[str, Any]) -> dict[str, Any]:
        async def _hang(_p: dict[str, Any]) -> dict[str, Any]:
            await asyncio.sleep(0.5)
            return {}

        await ctx.step("hang", _hang, {})
        return {}

    with pytest.raises(StepTimeoutError):
        await runner.run(slow_wf, {})

    slow_runs = [r for r in await store.list_runs() if r.id != exceeded.id]
    assert slow_runs[0].status == RunStatus.FAILED_RETRYABLE.value
    slow_steps = await store.list_steps(slow_runs[0].id)
    assert slow_steps[0].status == StepStatus.FAILED.value


async def test_fastapi_health_runs_steps_verify_and_security_headers() -> None:
    # 1. Unconfigured DB -> live=200, ready=503
    settings = TraceVaultSettings(_env_file=None)
    unconfigured_app = create_app(settings=settings, store=None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=unconfigured_app), base_url="http://test"
    ) as client:
        live = await client.get("/api/v1/health/live")
        assert live.status_code == 200
        assert live.headers["x-content-type-options"] == "nosniff"
        assert live.headers["x-frame-options"] == "DENY"

        ready = await client.get("/api/v1/health/ready")
        assert ready.status_code == 503
        assert ready.json()["database"] == "unconfigured"

    # 2. Configured store -> live=200, ready=200, runs/steps/verify work
    store = InMemoryTraceStore()
    runner = DurableRunner(store)

    @workflow("echo_wf")
    async def echo_wf(ctx: RunContext, inp: dict[str, Any]) -> dict[str, Any]:
        res = await ctx.step("echo", lambda p: {"echo": p["msg"]}, inp)
        return dict(res)

    run = await runner.run(echo_wf, {"msg": "ping"})
    app = create_app(settings=settings, store=store)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        assert (await client.get("/api/v1/health/ready")).status_code == 200
        runs_resp = await client.get("/api/v1/runs")
        assert runs_resp.status_code == 200
        assert runs_resp.json()[0]["id"] == str(run.id)

        detail = await client.get(f"/api/v1/runs/{run.id}")
        assert detail.status_code == 200
        assert detail.json()["final_output_json"] == {"echo": "ping"}

        steps_resp = await client.get(f"/api/v1/runs/{run.id}/steps")
        assert steps_resp.status_code == 200
        assert len(steps_resp.json()) == 1

        verify_resp = await client.get(f"/api/v1/runs/{run.id}/verify")
        assert verify_resp.status_code == 200
        assert verify_resp.json()["valid"] is True
        assert verify_resp.json()["step_count"] == 1
