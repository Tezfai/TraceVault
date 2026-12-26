"""FastAPI routes: health/readiness, append-only trace runs, and signed cassettes."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse

from tracevault import __version__
from tracevault.api.schemas import (
    CassetteCreateRequest,
    CassetteEntryResponse,
    CassetteManifestResponse,
    CassetteVerifyResponse,
    ChainVerifyResponse,
    LiveHealthResponse,
    ReadyHealthResponse,
    RunDetailResponse,
    RunSummaryResponse,
    TraceStepResponse,
)
from tracevault.config.settings import TraceVaultSettings
from tracevault.gateway.cassette import (
    CassetteEntryRecord,
    CassetteStore,
    build_cassette_bundle,
    verify_cassette_bundle,
)
from tracevault.redaction.redactor import RedactionPipeline
from tracevault.runner.store import TraceStore, verify_step_chain

router = APIRouter(prefix="/api/v1")


def _get_store(request: Request) -> TraceStore | None:
    store: TraceStore | None = getattr(request.app.state, "trace_store", None)
    return store


def _get_cassette_store(request: Request) -> CassetteStore | None:
    store: CassetteStore | None = getattr(request.app.state, "cassette_store", None)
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


def _require_cassette_store(request: Request) -> CassetteStore:
    store = _get_cassette_store(request)
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Cassette store is not configured",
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


@router.post(
    "/cassettes",
    response_model=CassetteManifestResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["cassettes"],
)
async def create_cassette(
    request: Request,
    payload: CassetteCreateRequest,
) -> CassetteManifestResponse:
    cassette_store = _require_cassette_store(request)
    settings = _get_settings(request)
    redactor = RedactionPipeline()
    cassette_id = uuid4()
    now = datetime.now(UTC)

    seen_keys: set[tuple[str, str, int]] = set()
    entries: list[CassetteEntryRecord] = []
    for item in payload.entries:
        dedup_key = (item.entry_type, item.canonical_request_hash, item.sequence_num)
        if dedup_key in seen_keys:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Duplicate cassette entry key ({item.entry_type}, "
                    f"{item.canonical_request_hash[:12]}, seq={item.sequence_num})"
                ),
            )
        seen_keys.add(dedup_key)
        redacted_meta = redactor.redact(item.matcher_metadata_json).payload
        redacted_resp = redactor.redact(item.response_payload_json).payload
        entries.append(
            CassetteEntryRecord(
                id=uuid4(),
                cassette_id=cassette_id,
                entry_type=item.entry_type,
                canonical_request_hash=item.canonical_request_hash,
                sequence_num=item.sequence_num,
                matcher_metadata_json=(
                    dict(redacted_meta) if isinstance(redacted_meta, dict) else {"v": redacted_meta}
                ),
                response_payload_json=(
                    dict(redacted_resp) if isinstance(redacted_resp, dict) else {"v": redacted_resp}
                ),
                recorded_latency_ms=item.recorded_latency_ms,
                entry_sha256="",
                created_at=now,
            )
        )

    signing_key = (
        settings.cassette_signing_key.get_secret_value()
        if settings.cassette_signing_key is not None
        else None
    )
    bundle = build_cassette_bundle(
        name=payload.name,
        entries=entries,
        cassette_id=cassette_id,
        source_run_id=payload.source_run_id,
        signing_key=signing_key,
    )
    saved = await cassette_store.save_cassette(bundle)
    m = saved.manifest
    return CassetteManifestResponse(
        id=m.id,
        name=m.name,
        source_run_id=m.source_run_id,
        content_sha256=m.content_sha256,
        signature_hmac=m.signature_hmac,
        redaction_version=m.redaction_version,
        entry_count=m.entry_count,
        created_at=m.created_at,
    )


@router.get("/cassettes", response_model=list[CassetteManifestResponse], tags=["cassettes"])
async def list_cassettes(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[CassetteManifestResponse]:
    cassette_store = _require_cassette_store(request)
    manifests = await cassette_store.list_cassettes(limit=limit)
    return [
        CassetteManifestResponse(
            id=m.id,
            name=m.name,
            source_run_id=m.source_run_id,
            content_sha256=m.content_sha256,
            signature_hmac=m.signature_hmac,
            redaction_version=m.redaction_version,
            entry_count=m.entry_count,
            created_at=m.created_at,
        )
        for m in manifests
    ]


@router.get(
    "/cassettes/{cassette_id}",
    response_model=CassetteManifestResponse,
    tags=["cassettes"],
)
async def get_cassette(request: Request, cassette_id: UUID) -> CassetteManifestResponse:
    cassette_store = _require_cassette_store(request)
    bundle = await cassette_store.get_cassette(cassette_id)
    if bundle is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cassette not found")
    m = bundle.manifest
    return CassetteManifestResponse(
        id=m.id,
        name=m.name,
        source_run_id=m.source_run_id,
        content_sha256=m.content_sha256,
        signature_hmac=m.signature_hmac,
        redaction_version=m.redaction_version,
        entry_count=m.entry_count,
        created_at=m.created_at,
    )


@router.get(
    "/cassettes/{cassette_id}/entries",
    response_model=list[CassetteEntryResponse],
    tags=["cassettes"],
)
async def list_cassette_entries(
    request: Request,
    cassette_id: UUID,
) -> list[CassetteEntryResponse]:
    cassette_store = _require_cassette_store(request)
    bundle = await cassette_store.get_cassette(cassette_id)
    if bundle is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cassette not found")
    return [
        CassetteEntryResponse(
            id=e.id,
            cassette_id=e.cassette_id,
            entry_type=e.entry_type,
            canonical_request_hash=e.canonical_request_hash,
            sequence_num=e.sequence_num,
            matcher_metadata_json=e.matcher_metadata_json,
            response_payload_json=e.response_payload_json,
            recorded_latency_ms=e.recorded_latency_ms,
            entry_sha256=e.entry_sha256,
            created_at=e.created_at,
        )
        for e in bundle.entries
    ]


@router.post(
    "/cassettes/{cassette_id}/verify",
    response_model=CassetteVerifyResponse,
    tags=["cassettes"],
)
async def verify_cassette(request: Request, cassette_id: UUID) -> CassetteVerifyResponse:
    cassette_store = _require_cassette_store(request)
    settings = _get_settings(request)
    bundle = await cassette_store.get_cassette(cassette_id)
    if bundle is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Cassette not found")
    signing_key = (
        settings.cassette_signing_key.get_secret_value()
        if settings.cassette_signing_key is not None
        else None
    )
    res = verify_cassette_bundle(bundle, signing_key=signing_key)
    return CassetteVerifyResponse(
        cassette_id=res.cassette_id,
        valid=res.valid,
        entry_count=res.entry_count,
        content_sha256_valid=res.content_sha256_valid,
        signature_valid=res.signature_valid,
        reason=res.reason,
    )
