"""Trace storage protocol, hash-chain verification, and InMemory/PostgreSQL stores."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from uuid import UUID, uuid4

from sqlalchemy import select

from tracevault.db.models import RunCheckpointModel, RunModel, TraceStepModel, WorkflowModel
from tracevault.db.session import DatabaseManager

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class WorkflowRecord:
    id: UUID
    name: str
    adapter_type: str
    config_hash: str
    git_sha: str | None
    created_at: datetime


@dataclass(frozen=True)
class RunRecord:
    id: UUID
    workflow_id: UUID
    mode: str
    status: str
    parent_run_id: UUID | None
    fork_step_index: int | None
    seed: int
    virtual_clock_start: datetime
    input_json: dict[str, Any]
    final_output_json: dict[str, Any] | None
    error_message: str | None
    total_tokens_in: int
    total_tokens_out: int
    total_latency_ms: int
    started_at: datetime
    completed_at: datetime | None


@dataclass(frozen=True)
class TraceStepRecord:
    id: UUID
    run_id: UUID
    step_index: int
    attempt: int
    parent_step_id: UUID | None
    step_type: str
    target_name: str
    idempotency_key: str
    request_hash: str
    response_hash: str
    request_redacted_json: dict[str, Any]
    response_redacted_json: dict[str, Any]
    model_id: str | None
    system_fingerprint: str | None
    tokens_in: int
    tokens_out: int
    latency_ms: int
    redaction_count: int
    status: str
    prev_step_hash: str
    step_hash: str
    created_at: datetime


@dataclass(frozen=True)
class CheckpointRecord:
    id: UUID
    run_id: UUID
    step_index: int
    state_blob_sha256: str
    runtime_state_json: dict[str, Any]
    virtual_clock_iso: str
    idempotency_key: str
    created_at: datetime


@dataclass(frozen=True)
class ChainVerificationResult:
    run_id: UUID
    valid: bool
    step_count: int
    head_hash: str
    first_invalid_step_index: int | None = None
    reason: str | None = None


def compute_step_hash(
    *,
    prev_step_hash: str,
    run_id: UUID,
    step_index: int,
    attempt: int,
    step_type: str,
    target_name: str,
    request_hash: str,
    response_hash: str,
    status: str,
) -> str:
    """Compute SHA-256 link for an append-only trace step."""
    material = (
        f"{prev_step_hash}|{run_id}|{step_index}|{attempt}|"
        f"{step_type}|{target_name}|{request_hash}|{response_hash}|{status}"
    ).encode()
    return hashlib.sha256(material).hexdigest()


def verify_step_chain(run_id: UUID, steps: Sequence[TraceStepRecord]) -> ChainVerificationResult:
    """Verify hash-chain continuity across an ordered sequence of trace steps."""
    expected_prev = GENESIS_HASH
    ordered = sorted(steps, key=lambda s: (s.step_index, s.attempt))
    for step in ordered:
        if step.run_id != run_id:
            return ChainVerificationResult(
                run_id=run_id,
                valid=False,
                step_count=len(ordered),
                head_hash=expected_prev,
                first_invalid_step_index=step.step_index,
                reason="step run_id mismatch",
            )
        if step.prev_step_hash != expected_prev:
            return ChainVerificationResult(
                run_id=run_id,
                valid=False,
                step_count=len(ordered),
                head_hash=expected_prev,
                first_invalid_step_index=step.step_index,
                reason="prev_step_hash mismatch",
            )
        recomputed = compute_step_hash(
            prev_step_hash=step.prev_step_hash,
            run_id=step.run_id,
            step_index=step.step_index,
            attempt=step.attempt,
            step_type=step.step_type,
            target_name=step.target_name,
            request_hash=step.request_hash,
            response_hash=step.response_hash,
            status=step.status,
        )
        if step.step_hash != recomputed:
            return ChainVerificationResult(
                run_id=run_id,
                valid=False,
                step_count=len(ordered),
                head_hash=expected_prev,
                first_invalid_step_index=step.step_index,
                reason="step_hash tampered or corrupted",
            )
        expected_prev = step.step_hash

    return ChainVerificationResult(
        run_id=run_id,
        valid=True,
        step_count=len(ordered),
        head_hash=expected_prev,
    )


class TraceStore(Protocol):
    async def upsert_workflow(
        self,
        *,
        name: str,
        adapter_type: str,
        config_hash: str,
        git_sha: str | None = None,
    ) -> WorkflowRecord: ...

    async def create_run(self, run: RunRecord) -> RunRecord: ...

    async def update_run_status(
        self,
        run_id: UUID,
        *,
        status: str,
        final_output_json: dict[str, Any] | None = None,
        error_message: str | None = None,
        total_tokens_in: int = 0,
        total_tokens_out: int = 0,
        total_latency_ms: int = 0,
        completed_at: datetime | None = None,
    ) -> RunRecord: ...

    async def get_run(self, run_id: UUID) -> RunRecord | None: ...

    async def list_runs(self, *, limit: int = 50) -> list[RunRecord]: ...

    async def append_step(self, step: TraceStepRecord) -> TraceStepRecord: ...

    async def list_steps(self, run_id: UUID) -> list[TraceStepRecord]: ...

    async def save_checkpoint(self, checkpoint: CheckpointRecord) -> CheckpointRecord: ...

    async def get_checkpoint(self, run_id: UUID, step_index: int) -> CheckpointRecord | None: ...

    async def get_latest_checkpoint(self, run_id: UUID) -> CheckpointRecord | None: ...

    async def is_ready(self) -> bool: ...


class InMemoryTraceStore:
    """Append-only in-memory TraceStore for zero-dependency deterministic unit tests."""

    def __init__(self) -> None:
        self._workflows: dict[tuple[str, str], WorkflowRecord] = {}
        self._runs: dict[UUID, RunRecord] = {}
        self._steps: dict[UUID, list[TraceStepRecord]] = {}
        self._checkpoints: dict[tuple[UUID, int], CheckpointRecord] = {}

    async def upsert_workflow(
        self,
        *,
        name: str,
        adapter_type: str,
        config_hash: str,
        git_sha: str | None = None,
    ) -> WorkflowRecord:
        key = (name, config_hash)
        existing = self._workflows.get(key)
        if existing is not None:
            return existing
        record = WorkflowRecord(
            id=uuid4(),
            name=name,
            adapter_type=adapter_type,
            config_hash=config_hash,
            git_sha=git_sha,
            created_at=datetime.now(UTC),
        )
        self._workflows[key] = record
        return record

    async def create_run(self, run: RunRecord) -> RunRecord:
        if run.id in self._runs:
            raise ValueError(f"Run {run.id} already exists")
        self._runs[run.id] = run
        self._steps[run.id] = []
        return run

    async def update_run_status(
        self,
        run_id: UUID,
        *,
        status: str,
        final_output_json: dict[str, Any] | None = None,
        error_message: str | None = None,
        total_tokens_in: int = 0,
        total_tokens_out: int = 0,
        total_latency_ms: int = 0,
        completed_at: datetime | None = None,
    ) -> RunRecord:
        existing = self._runs.get(run_id)
        if existing is None:
            raise KeyError(f"Run {run_id} not found")
        updated = RunRecord(
            id=existing.id,
            workflow_id=existing.workflow_id,
            mode=existing.mode,
            status=status,
            parent_run_id=existing.parent_run_id,
            fork_step_index=existing.fork_step_index,
            seed=existing.seed,
            virtual_clock_start=existing.virtual_clock_start,
            input_json=existing.input_json,
            final_output_json=final_output_json,
            error_message=error_message,
            total_tokens_in=total_tokens_in,
            total_tokens_out=total_tokens_out,
            total_latency_ms=total_latency_ms,
            started_at=existing.started_at,
            completed_at=completed_at,
        )
        self._runs[run_id] = updated
        return updated

    async def get_run(self, run_id: UUID) -> RunRecord | None:
        return self._runs.get(run_id)

    async def list_runs(self, *, limit: int = 50) -> list[RunRecord]:
        ordered = sorted(self._runs.values(), key=lambda r: r.started_at, reverse=True)
        return ordered[:limit]

    async def append_step(self, step: TraceStepRecord) -> TraceStepRecord:
        steps = self._steps.setdefault(step.run_id, [])
        for existing in steps:
            if existing.step_index == step.step_index and existing.attempt == step.attempt:
                raise ValueError(
                    f"Duplicate step ({step.run_id}, {step.step_index}, attempt={step.attempt})"
                )
        steps.append(step)
        return step

    async def list_steps(self, run_id: UUID) -> list[TraceStepRecord]:
        return sorted(self._steps.get(run_id, []), key=lambda s: (s.step_index, s.attempt))

    async def save_checkpoint(self, checkpoint: CheckpointRecord) -> CheckpointRecord:
        key = (checkpoint.run_id, checkpoint.step_index)
        if key not in self._checkpoints:
            self._checkpoints[key] = checkpoint
        return self._checkpoints[key]

    async def get_checkpoint(self, run_id: UUID, step_index: int) -> CheckpointRecord | None:
        return self._checkpoints.get((run_id, step_index))

    async def get_latest_checkpoint(self, run_id: UUID) -> CheckpointRecord | None:
        matching = [cp for (rid, _), cp in self._checkpoints.items() if rid == run_id]
        if not matching:
            return None
        return max(matching, key=lambda cp: cp.step_index)

    async def is_ready(self) -> bool:
        return True


def _workflow_to_record(model: WorkflowModel) -> WorkflowRecord:
    return WorkflowRecord(
        id=model.id,
        name=model.name,
        adapter_type=model.adapter_type,
        config_hash=model.config_hash,
        git_sha=model.git_sha,
        created_at=model.created_at,
    )


def _run_to_record(model: RunModel) -> RunRecord:
    return RunRecord(
        id=model.id,
        workflow_id=model.workflow_id,
        mode=model.mode,
        status=model.status,
        parent_run_id=model.parent_run_id,
        fork_step_index=model.fork_step_index,
        seed=model.seed,
        virtual_clock_start=model.virtual_clock_start,
        input_json=dict(model.input_json),
        final_output_json=(
            dict(model.final_output_json) if model.final_output_json is not None else None
        ),
        error_message=model.error_message,
        total_tokens_in=model.total_tokens_in,
        total_tokens_out=model.total_tokens_out,
        total_latency_ms=model.total_latency_ms,
        started_at=model.started_at,
        completed_at=model.completed_at,
    )


def _step_to_record(model: TraceStepModel) -> TraceStepRecord:
    return TraceStepRecord(
        id=model.id,
        run_id=model.run_id,
        step_index=model.step_index,
        attempt=model.attempt,
        parent_step_id=model.parent_step_id,
        step_type=model.step_type,
        target_name=model.target_name,
        idempotency_key=model.idempotency_key,
        request_hash=model.request_hash,
        response_hash=model.response_hash,
        request_redacted_json=dict(model.request_redacted_json),
        response_redacted_json=dict(model.response_redacted_json),
        model_id=model.model_id,
        system_fingerprint=model.system_fingerprint,
        tokens_in=model.tokens_in,
        tokens_out=model.tokens_out,
        latency_ms=model.latency_ms,
        redaction_count=model.redaction_count,
        status=model.status,
        prev_step_hash=model.prev_step_hash,
        step_hash=model.step_hash,
        created_at=model.created_at,
    )


def _checkpoint_to_record(model: RunCheckpointModel) -> CheckpointRecord:
    return CheckpointRecord(
        id=model.id,
        run_id=model.run_id,
        step_index=model.step_index,
        state_blob_sha256=model.state_blob_sha256,
        runtime_state_json=dict(model.runtime_state_json),
        virtual_clock_iso=model.virtual_clock_iso,
        idempotency_key=model.idempotency_key,
        created_at=model.created_at,
    )


class PostgresTraceStore:
    """Authoritative async PostgreSQL TraceStore backed by SQLAlchemy 2.x."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    async def upsert_workflow(
        self,
        *,
        name: str,
        adapter_type: str,
        config_hash: str,
        git_sha: str | None = None,
    ) -> WorkflowRecord:
        async with self._db.session() as session:
            stmt = select(WorkflowModel).where(
                WorkflowModel.name == name,
                WorkflowModel.config_hash == config_hash,
            )
            existing = (await session.execute(stmt)).scalar_one_or_none()
            if existing is not None:
                return _workflow_to_record(existing)

            model = WorkflowModel(
                id=uuid4(),
                name=name,
                adapter_type=adapter_type,
                config_hash=config_hash,
                git_sha=git_sha,
            )
            session.add(model)
            await session.commit()
            await session.refresh(model)
            return _workflow_to_record(model)

    async def create_run(self, run: RunRecord) -> RunRecord:
        async with self._db.session() as session:
            model = RunModel(
                id=run.id,
                workflow_id=run.workflow_id,
                mode=run.mode,
                status=run.status,
                parent_run_id=run.parent_run_id,
                fork_step_index=run.fork_step_index,
                seed=run.seed,
                virtual_clock_start=run.virtual_clock_start,
                input_json=run.input_json,
                final_output_json=run.final_output_json,
                error_message=run.error_message,
                total_tokens_in=run.total_tokens_in,
                total_tokens_out=run.total_tokens_out,
                total_latency_ms=run.total_latency_ms,
                started_at=run.started_at,
                completed_at=run.completed_at,
            )
            session.add(model)
            await session.commit()
            await session.refresh(model)
            return _run_to_record(model)

    async def update_run_status(
        self,
        run_id: UUID,
        *,
        status: str,
        final_output_json: dict[str, Any] | None = None,
        error_message: str | None = None,
        total_tokens_in: int = 0,
        total_tokens_out: int = 0,
        total_latency_ms: int = 0,
        completed_at: datetime | None = None,
    ) -> RunRecord:
        async with self._db.session() as session:
            model = await session.get(RunModel, run_id)
            if model is None:
                raise KeyError(f"Run {run_id} not found")
            model.status = status
            model.final_output_json = final_output_json
            model.error_message = error_message
            model.total_tokens_in = total_tokens_in
            model.total_tokens_out = total_tokens_out
            model.total_latency_ms = total_latency_ms
            model.completed_at = completed_at
            await session.commit()
            await session.refresh(model)
            return _run_to_record(model)

    async def get_run(self, run_id: UUID) -> RunRecord | None:
        async with self._db.session() as session:
            model = await session.get(RunModel, run_id)
            return _run_to_record(model) if model is not None else None

    async def list_runs(self, *, limit: int = 50) -> list[RunRecord]:
        async with self._db.session() as session:
            stmt = select(RunModel).order_by(RunModel.started_at.desc()).limit(limit)
            rows = (await session.execute(stmt)).scalars().all()
            return [_run_to_record(row) for row in rows]

    async def append_step(self, step: TraceStepRecord) -> TraceStepRecord:
        async with self._db.session() as session:
            model = TraceStepModel(
                id=step.id,
                run_id=step.run_id,
                step_index=step.step_index,
                attempt=step.attempt,
                parent_step_id=step.parent_step_id,
                step_type=step.step_type,
                target_name=step.target_name,
                idempotency_key=step.idempotency_key,
                request_hash=step.request_hash,
                response_hash=step.response_hash,
                request_redacted_json=step.request_redacted_json,
                response_redacted_json=step.response_redacted_json,
                model_id=step.model_id,
                system_fingerprint=step.system_fingerprint,
                tokens_in=step.tokens_in,
                tokens_out=step.tokens_out,
                latency_ms=step.latency_ms,
                redaction_count=step.redaction_count,
                status=step.status,
                prev_step_hash=step.prev_step_hash,
                step_hash=step.step_hash,
                created_at=step.created_at,
            )
            session.add(model)
            await session.commit()
            await session.refresh(model)
            return _step_to_record(model)

    async def list_steps(self, run_id: UUID) -> list[TraceStepRecord]:
        async with self._db.session() as session:
            stmt = (
                select(TraceStepModel)
                .where(TraceStepModel.run_id == run_id)
                .order_by(TraceStepModel.step_index.asc(), TraceStepModel.attempt.asc())
            )
            rows = (await session.execute(stmt)).scalars().all()
            return [_step_to_record(row) for row in rows]

    async def save_checkpoint(self, checkpoint: CheckpointRecord) -> CheckpointRecord:
        async with self._db.session() as session:
            stmt = select(RunCheckpointModel).where(
                RunCheckpointModel.run_id == checkpoint.run_id,
                RunCheckpointModel.step_index == checkpoint.step_index,
            )
            existing = (await session.execute(stmt)).scalar_one_or_none()
            if existing is not None:
                return _checkpoint_to_record(existing)
            model = RunCheckpointModel(
                id=checkpoint.id,
                run_id=checkpoint.run_id,
                step_index=checkpoint.step_index,
                state_blob_sha256=checkpoint.state_blob_sha256,
                runtime_state_json=checkpoint.runtime_state_json,
                virtual_clock_iso=checkpoint.virtual_clock_iso,
                idempotency_key=checkpoint.idempotency_key,
                created_at=checkpoint.created_at,
            )
            session.add(model)
            await session.commit()
            await session.refresh(model)
            return _checkpoint_to_record(model)

    async def get_checkpoint(self, run_id: UUID, step_index: int) -> CheckpointRecord | None:
        async with self._db.session() as session:
            stmt = select(RunCheckpointModel).where(
                RunCheckpointModel.run_id == run_id,
                RunCheckpointModel.step_index == step_index,
            )
            row = (await session.execute(stmt)).scalar_one_or_none()
            return _checkpoint_to_record(row) if row is not None else None

    async def get_latest_checkpoint(self, run_id: UUID) -> CheckpointRecord | None:
        async with self._db.session() as session:
            stmt = (
                select(RunCheckpointModel)
                .where(RunCheckpointModel.run_id == run_id)
                .order_by(RunCheckpointModel.step_index.desc())
                .limit(1)
            )
            row = (await session.execute(stmt)).scalar_one_or_none()
            return _checkpoint_to_record(row) if row is not None else None

    async def is_ready(self) -> bool:
        return await self._db.is_ready()
