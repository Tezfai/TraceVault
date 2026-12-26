"""Durable Agent Runner with per-step checkpoints, redaction, and crash-resume."""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from tracevault.config.settings import ExecutionMode
from tracevault.gateway.canonicalizer import canonical_sha256
from tracevault.redaction.redactor import RedactionPipeline
from tracevault.runner.runtime import DeterministicRuntime, SeededRandom, VirtualClock
from tracevault.runner.store import (
    GENESIS_HASH,
    ChainVerificationResult,
    CheckpointRecord,
    RunRecord,
    TraceStepRecord,
    TraceStore,
    compute_step_hash,
    verify_step_chain,
)


class StepType(StrEnum):
    LLM = "llm"
    TOOL = "tool"
    HTTP = "http"
    BROWSER = "browser"
    STATE = "state"


class RunStatus(StrEnum):
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED_RETRYABLE = "FAILED_RETRYABLE"
    FAILED_TERMINAL = "FAILED_TERMINAL"
    DIVERGED = "DIVERGED"


class StepStatus(StrEnum):
    COMMITTED = "COMMITTED"
    FAILED = "FAILED"


class TraceVaultRunnerError(Exception):
    """Base error for DurableRunner failures."""


class MaxStepsExceededError(TraceVaultRunnerError):
    """Raised when a workflow attempts to exceed TRACEVAULT_MAX_STEPS_PER_RUN."""


class StepTimeoutError(TraceVaultRunnerError):
    """Raised when a single step exceeds TRACEVAULT_STEP_TIMEOUT_MS."""


class RunNotFoundError(TraceVaultRunnerError):
    """Raised when attempting to resume or inspect a missing run_id."""


class ReplayDivergenceError(TraceVaultRunnerError):
    """Raised when a resumed workflow diverges from its committed prefix."""


@dataclass(frozen=True)
class StepMetadata:
    model_id: str | None = None
    system_fingerprint: str | None = None
    tokens_in: int = 0
    tokens_out: int = 0
    latency_ms: int | None = None


WorkflowFunc = Callable[["RunContext", dict[str, Any]], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class WorkflowDefinition:
    name: str
    fn: WorkflowFunc
    adapter_type: str = "native"
    git_sha: str | None = None

    @property
    def config_hash(self) -> str:
        return canonical_sha256(
            {
                "name": self.name,
                "adapter_type": self.adapter_type,
                "qualname": getattr(self.fn, "__qualname__", self.name),
            }
        )


def workflow(
    name: str,
    *,
    adapter_type: str = "native",
    git_sha: str | None = None,
) -> Callable[[WorkflowFunc], WorkflowDefinition]:
    """Decorator registering an async agent workflow for durable execution."""

    def _decorator(fn: WorkflowFunc) -> WorkflowDefinition:
        return WorkflowDefinition(
            name=name,
            fn=fn,
            adapter_type=adapter_type,
            git_sha=git_sha,
        )

    return _decorator


class RunContext:
    """Execution context injected into workflows for deterministic steps and virtual runtime."""

    def __init__(
        self,
        *,
        run_id: UUID,
        mode: ExecutionMode,
        seed: int,
        runtime: DeterministicRuntime,
        store: TraceStore,
        redactor: RedactionPipeline,
        max_steps: int,
        step_timeout_ms: int,
        committed_steps: dict[int, TraceStepRecord],
        attempt_counts: dict[int, int],
        prev_step_hash: str,
    ) -> None:
        self.run_id = run_id
        self.mode = mode
        self.seed = seed
        self.runtime = runtime
        self._store = store
        self._redactor = redactor
        self._max_steps = max_steps
        self._step_timeout_ms = step_timeout_ms
        self._committed_steps = committed_steps
        self._attempt_counts = attempt_counts
        self._prev_step_hash = prev_step_hash
        self._step_index = 0
        self.total_tokens_in = sum(s.tokens_in for s in committed_steps.values())
        self.total_tokens_out = sum(s.tokens_out for s in committed_steps.values())
        self.total_latency_ms = sum(s.latency_ms for s in committed_steps.values())

    @property
    def current_step_index(self) -> int:
        return self._step_index

    @property
    def clock(self) -> VirtualClock:
        return self.runtime.clock

    @property
    def rng(self) -> SeededRandom:
        return self.runtime.rng

    def now(self) -> datetime:
        return self.runtime.now()

    def uuid4(self) -> UUID:
        return self.runtime.uuid4()

    async def step(
        self,
        target_name: str,
        fn: Callable[[dict[str, Any]], Any],
        payload: dict[str, Any],
        *,
        step_type: StepType = StepType.TOOL,
        metadata: StepMetadata | None = None,
    ) -> Any:
        """Execute a durable step or fast-forward from committed checkpoint on resume."""
        idx = self._step_index
        if idx >= self._max_steps:
            raise MaxStepsExceededError(
                f"Run {self.run_id} exceeded max_steps limit ({self._max_steps})"
            )

        self.runtime.uuids.set_step_index(idx)
        req_redacted = self._redactor.redact(payload)
        req_payload = (
            req_redacted.payload
            if isinstance(req_redacted.payload, dict)
            else {"value": req_redacted.payload}
        )
        request_hash = canonical_sha256(req_payload)

        # Fast-forward committed prefix steps during crash-resume without re-invoking fn.
        committed = self._committed_steps.get(idx)
        if committed is not None:
            if (
                committed.step_type != step_type.value
                or committed.target_name != target_name
                or committed.request_hash != request_hash
            ):
                raise ReplayDivergenceError(
                    f"Committed prefix divergence at step {idx}: expected "
                    f"({committed.step_type}, {committed.target_name}, {committed.request_hash}), "
                    f"got ({step_type.value}, {target_name}, {request_hash})"
                )
            checkpoint = await self._store.get_checkpoint(self.run_id, idx)
            if checkpoint is not None:
                self.runtime.restore(checkpoint.runtime_state_json)
            self._step_index = idx + 1
            return committed.response_redacted_json.get("output")

        attempt = self._attempt_counts.get(idx, 0) + 1
        self._attempt_counts[idx] = attempt
        idempotency_key = canonical_sha256(
            {
                "run_id": str(self.run_id),
                "step_index": idx,
                "request_hash": request_hash,
            }
        )
        started = time.perf_counter()
        try:
            raw_call = fn(payload)
            if inspect.isawaitable(raw_call):
                raw_output = await asyncio.wait_for(
                    raw_call, timeout=self._step_timeout_ms / 1000.0
                )
            else:
                raw_output = raw_call
        except TimeoutError as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            await self._record_failed_step(
                step_index=idx,
                attempt=attempt,
                step_type=step_type,
                target_name=target_name,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                request_redacted=req_payload,
                req_redactions=req_redacted.redaction_count,
                error_text=f"Step timed out after {self._step_timeout_ms}ms",
                latency_ms=elapsed_ms,
            )
            raise StepTimeoutError(
                f"Step {idx} ({target_name}) exceeded timeout {self._step_timeout_ms}ms"
            ) from exc
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            await self._record_failed_step(
                step_index=idx,
                attempt=attempt,
                step_type=step_type,
                target_name=target_name,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                request_redacted=req_payload,
                req_redactions=req_redacted.redaction_count,
                error_text=f"{type(exc).__name__}: {exc}",
                latency_ms=elapsed_ms,
            )
            raise

        elapsed_ms = int((time.perf_counter() - started) * 1000)
        meta = metadata or StepMetadata()
        recorded_latency = meta.latency_ms if meta.latency_ms is not None else elapsed_ms

        resp_redacted = self._redactor.redact({"output": raw_output})
        resp_payload = (
            resp_redacted.payload
            if isinstance(resp_redacted.payload, dict)
            else {"output": resp_redacted.payload}
        )
        response_hash = canonical_sha256(resp_payload)

        step_hash = compute_step_hash(
            prev_step_hash=self._prev_step_hash,
            run_id=self.run_id,
            step_index=idx,
            attempt=attempt,
            step_type=step_type.value,
            target_name=target_name,
            request_hash=request_hash,
            response_hash=response_hash,
            status=StepStatus.COMMITTED.value,
        )
        step_record = TraceStepRecord(
            id=uuid4(),
            run_id=self.run_id,
            step_index=idx,
            attempt=attempt,
            parent_step_id=None,
            step_type=step_type.value,
            target_name=target_name,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
            response_hash=response_hash,
            request_redacted_json=req_payload,
            response_redacted_json=resp_payload,
            model_id=meta.model_id,
            system_fingerprint=meta.system_fingerprint,
            tokens_in=meta.tokens_in,
            tokens_out=meta.tokens_out,
            latency_ms=recorded_latency,
            redaction_count=req_redacted.redaction_count + resp_redacted.redaction_count,
            status=StepStatus.COMMITTED.value,
            prev_step_hash=self._prev_step_hash,
            step_hash=step_hash,
            created_at=datetime.now(UTC),
        )
        await self._store.append_step(step_record)
        self._prev_step_hash = step_hash
        self._committed_steps[idx] = step_record

        runtime_snap = self.runtime.snapshot()
        checkpoint = CheckpointRecord(
            id=uuid4(),
            run_id=self.run_id,
            step_index=idx,
            state_blob_sha256=canonical_sha256(runtime_snap),
            runtime_state_json=runtime_snap,
            virtual_clock_iso=str(runtime_snap["clock"]["current_iso"]),
            idempotency_key=idempotency_key,
            created_at=datetime.now(UTC),
        )
        await self._store.save_checkpoint(checkpoint)

        self.total_tokens_in += meta.tokens_in
        self.total_tokens_out += meta.tokens_out
        self.total_latency_ms += recorded_latency
        self._step_index = idx + 1
        return resp_payload.get("output")

    async def _record_failed_step(
        self,
        *,
        step_index: int,
        attempt: int,
        step_type: StepType,
        target_name: str,
        idempotency_key: str,
        request_hash: str,
        request_redacted: dict[str, Any],
        req_redactions: int,
        error_text: str,
        latency_ms: int,
    ) -> None:
        err_redacted = self._redactor.redact({"error": error_text})
        err_payload = (
            err_redacted.payload
            if isinstance(err_redacted.payload, dict)
            else {"error": str(err_redacted.payload)}
        )
        response_hash = canonical_sha256(err_payload)
        step_hash = compute_step_hash(
            prev_step_hash=self._prev_step_hash,
            run_id=self.run_id,
            step_index=step_index,
            attempt=attempt,
            step_type=step_type.value,
            target_name=target_name,
            request_hash=request_hash,
            response_hash=response_hash,
            status=StepStatus.FAILED.value,
        )
        failed_step = TraceStepRecord(
            id=uuid4(),
            run_id=self.run_id,
            step_index=step_index,
            attempt=attempt,
            parent_step_id=None,
            step_type=step_type.value,
            target_name=target_name,
            idempotency_key=idempotency_key,
            request_hash=request_hash,
            response_hash=response_hash,
            request_redacted_json=request_redacted,
            response_redacted_json=err_payload,
            model_id=None,
            system_fingerprint=None,
            tokens_in=0,
            tokens_out=0,
            latency_ms=latency_ms,
            redaction_count=req_redactions + err_redacted.redaction_count,
            status=StepStatus.FAILED.value,
            prev_step_hash=self._prev_step_hash,
            step_hash=step_hash,
            created_at=datetime.now(UTC),
        )
        await self._store.append_step(failed_step)
        self._prev_step_hash = step_hash


class DurableRunner:
    """Executes and resumes workflows with append-only hash-chained steps and checkpoints."""

    def __init__(
        self,
        store: TraceStore,
        *,
        redactor: RedactionPipeline | None = None,
        max_steps: int = 50,
        step_timeout_ms: int = 15000,
    ) -> None:
        self._store = store
        self._redactor = redactor or RedactionPipeline()
        self._max_steps = max_steps
        self._step_timeout_ms = step_timeout_ms

    async def run(
        self,
        wf: WorkflowDefinition,
        input_data: dict[str, Any],
        *,
        seed: int = 42,
        virtual_clock_start: datetime | None = None,
        mode: ExecutionMode = ExecutionMode.RECORD,
    ) -> RunRecord:
        clock_start = (virtual_clock_start or datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)).astimezone(
            UTC
        )
        wf_rec = await self._store.upsert_workflow(
            name=wf.name,
            adapter_type=wf.adapter_type,
            config_hash=wf.config_hash,
            git_sha=wf.git_sha,
        )
        redacted_input = self._redactor.redact(input_data).payload
        input_payload = (
            redacted_input if isinstance(redacted_input, dict) else {"value": redacted_input}
        )
        run_record = RunRecord(
            id=uuid4(),
            workflow_id=wf_rec.id,
            mode=mode.value,
            status=RunStatus.RUNNING.value,
            parent_run_id=None,
            fork_step_index=None,
            seed=seed,
            virtual_clock_start=clock_start,
            input_json=input_payload,
            final_output_json=None,
            error_message=None,
            total_tokens_in=0,
            total_tokens_out=0,
            total_latency_ms=0,
            started_at=datetime.now(UTC),
            completed_at=None,
        )
        await self._store.create_run(run_record)
        return await self._execute_run(run_record, wf, input_data)

    async def resume(self, run_id: UUID, wf: WorkflowDefinition) -> RunRecord:
        """Resume an incomplete or crashed run from its last committed step checkpoint."""
        existing = await self._store.get_run(run_id)
        if existing is None:
            raise RunNotFoundError(f"Run {run_id} not found")
        if existing.status == RunStatus.COMPLETED.value:
            return existing
        return await self._execute_run(existing, wf, existing.input_json)

    async def verify_run(self, run_id: UUID) -> ChainVerificationResult:
        """Verify append-only SHA-256 step hash chain for run_id."""
        existing = await self._store.get_run(run_id)
        if existing is None:
            raise RunNotFoundError(f"Run {run_id} not found")
        steps = await self._store.list_steps(run_id)
        return verify_step_chain(run_id, steps)

    async def _execute_run(
        self,
        run_record: RunRecord,
        wf: WorkflowDefinition,
        input_data: dict[str, Any],
    ) -> RunRecord:
        existing_steps = await self._store.list_steps(run_record.id)
        committed: dict[int, TraceStepRecord] = {}
        attempt_counts: dict[int, int] = {}
        prev_hash = GENESIS_HASH
        for step in existing_steps:
            attempt_counts[step.step_index] = max(
                attempt_counts.get(step.step_index, 0), step.attempt
            )
            if step.status == StepStatus.COMMITTED.value:
                committed[step.step_index] = step
            prev_hash = step.step_hash

        runtime = DeterministicRuntime.create(
            seed=run_record.seed,
            virtual_clock_start=run_record.virtual_clock_start,
        )
        ctx = RunContext(
            run_id=run_record.id,
            mode=ExecutionMode(run_record.mode),
            seed=run_record.seed,
            runtime=runtime,
            store=self._store,
            redactor=self._redactor,
            max_steps=self._max_steps,
            step_timeout_ms=self._step_timeout_ms,
            committed_steps=committed,
            attempt_counts=attempt_counts,
            prev_step_hash=prev_hash,
        )

        try:
            output = await wf.fn(ctx, input_data)
        except MaxStepsExceededError as exc:
            return await self._store.update_run_status(
                run_record.id,
                status=RunStatus.FAILED_TERMINAL.value,
                error_message=self._redactor.redact_text(str(exc)),
                total_tokens_in=ctx.total_tokens_in,
                total_tokens_out=ctx.total_tokens_out,
                total_latency_ms=ctx.total_latency_ms,
                completed_at=datetime.now(UTC),
            )
        except ReplayDivergenceError as exc:
            return await self._store.update_run_status(
                run_record.id,
                status=RunStatus.DIVERGED.value,
                error_message=self._redactor.redact_text(str(exc)),
                total_tokens_in=ctx.total_tokens_in,
                total_tokens_out=ctx.total_tokens_out,
                total_latency_ms=ctx.total_latency_ms,
                completed_at=datetime.now(UTC),
            )
        except Exception as exc:
            await self._store.update_run_status(
                run_record.id,
                status=RunStatus.FAILED_RETRYABLE.value,
                error_message=self._redactor.redact_text(f"{type(exc).__name__}: {exc}"),
                total_tokens_in=ctx.total_tokens_in,
                total_tokens_out=ctx.total_tokens_out,
                total_latency_ms=ctx.total_latency_ms,
                completed_at=None,
            )
            raise

        redacted_output = self._redactor.redact(output).payload
        output_payload = (
            redacted_output if isinstance(redacted_output, dict) else {"output": redacted_output}
        )
        return await self._store.update_run_status(
            run_record.id,
            status=RunStatus.COMPLETED.value,
            final_output_json=output_payload,
            error_message=None,
            total_tokens_in=ctx.total_tokens_in,
            total_tokens_out=ctx.total_tokens_out,
            total_latency_ms=ctx.total_latency_ms,
            completed_at=datetime.now(UTC),
        )
