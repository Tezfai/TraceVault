"""FastAPI Phase 1 routes: health/readiness and append-only trace run inspection."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse

from tracevault import __version__
from tracevault.api.schemas import (
    ChainVerifyResponse,
    LiveHealthResponse,
    ReadyHealthResponse,
    RunDetailResponse,
    RunSummaryResponse,
    TraceStepResponse,
)
from tracevault.config.settings import TraceVaultSettings
from tracevault.runner.store import TraceStore, verify_step_chain

router = APIRouter(prefix="/api/v1")


def _get_store(request: Request) -> TraceStore | None:
    store: TraceStore | None = getattr(request.app.state, "trace_store", None)
    return store


def _get_settings(request: Request) -> TraceVaultSettings:
    settings: TraceVaultSettings = request.app.state.settings
    return settings


def _require_store(request: Request) -> TraceStore:
    store = _get_store(request)
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Trace database is not configured",
        )
    return store


@router.get("/health/live", response_model=LiveHealthResponse, tags=["health"])
async def health_live() -> LiveHealthResponse:
    return LiveHealthResponse(status="live", version=__version__)


@router.get("/health/ready", response_model=ReadyHealthResponse, tags=["health"])
async def health_ready(request: Request) -> ReadyHealthResponse | JSONResponse:
    settings = _get_settings(request)
    store = _get_store(request)
    if store is None:
        payload = ReadyHealthResponse(
            status="not_ready",
            database="unconfigured",
            execution_mode=settings.tracevault_execution_mode.value,
            llm_provider=settings.llm_provider.value,
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(mode="json"),
        )
    ready = await store.is_ready()
    if not ready:
        payload = ReadyHealthResponse(
            status="not_ready",
            database="unavailable",
            execution_mode=settings.tracevault_execution_mode.value,
            llm_provider=settings.llm_provider.value,
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(mode="json"),
        )
    return ReadyHealthResponse(
        status="ready",
        database="connected",
        execution_mode=settings.tracevault_execution_mode.value,
        llm_provider=settings.llm_provider.value,
    )


@router.get("/runs", response_model=list[RunSummaryResponse], tags=["runs"])
async def list_runs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[RunSummaryResponse]:
    store = _require_store(request)
    runs = await store.list_runs(limit=limit)
    return [
        RunSummaryResponse(
            id=r.id,
            workflow_id=r.workflow_id,
            mode=r.mode,
            status=r.status,
            seed=r.seed,
            total_tokens_in=r.total_tokens_in,
            total_tokens_out=r.total_tokens_out,
            total_latency_ms=r.total_latency_ms,
            started_at=r.started_at,
            completed_at=r.completed_at,
        )
        for r in runs
    ]


@router.get("/runs/{run_id}", response_model=RunDetailResponse, tags=["runs"])
async def get_run(request: Request, run_id: UUID) -> RunDetailResponse:
    store = _require_store(request)
    run = await store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    return RunDetailResponse(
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


@router.get("/runs/{run_id}/steps", response_model=list[TraceStepResponse], tags=["runs"])
async def list_run_steps(request: Request, run_id: UUID) -> list[TraceStepResponse]:
    store = _require_store(request)
    run = await store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    steps = await store.list_steps(run_id)
    return [
        TraceStepResponse(
            id=s.id,
            run_id=s.run_id,
            step_index=s.step_index,
            attempt=s.attempt,
            step_type=s.step_type,
            target_name=s.target_name,
            idempotency_key=s.idempotency_key,
            request_hash=s.request_hash,
            response_hash=s.response_hash,
            request_redacted_json=s.request_redacted_json,
            response_redacted_json=s.response_redacted_json,
            model_id=s.model_id,
            system_fingerprint=s.system_fingerprint,
            tokens_in=s.tokens_in,
            tokens_out=s.tokens_out,
            latency_ms=s.latency_ms,
            redaction_count=s.redaction_count,
            status=s.status,
            prev_step_hash=s.prev_step_hash,
            step_hash=s.step_hash,
            created_at=s.created_at,
        )
        for s in steps
    ]


@router.get("/runs/{run_id}/verify", response_model=ChainVerifyResponse, tags=["runs"])
async def verify_run_chain(request: Request, run_id: UUID) -> ChainVerifyResponse:
    store = _require_store(request)
    run = await store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Run not found")
    steps = await store.list_steps(run_id)
    result = verify_step_chain(run_id, steps)
    return ChainVerifyResponse(
        run_id=result.run_id,
        valid=result.valid,
        step_count=result.step_count,
        head_hash=result.head_hash,
        first_invalid_step_index=result.first_invalid_step_index,
        reason=result.reason,
    )
