"""Strict Pydantic v2 request/response contracts for TraceVault API."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LiveHealthResponse(StrictModel):
    status: str
    service: str = "tracevault"
    version: str = "0.1.0"


class ReadyHealthResponse(StrictModel):
    status: str
    database: str
    execution_mode: str
    llm_provider: str


class RunSummaryResponse(StrictModel):
    id: UUID
    workflow_id: UUID
    mode: str
    status: str
    seed: int
    total_tokens_in: int
    total_tokens_out: int
    total_latency_ms: int
    started_at: datetime
    completed_at: datetime | None


class RunDetailResponse(RunSummaryResponse):
    parent_run_id: UUID | None
    fork_step_index: int | None
    virtual_clock_start: datetime
    input_json: dict[str, Any]
    final_output_json: dict[str, Any] | None
    error_message: str | None


class TraceStepResponse(StrictModel):
    id: UUID
    run_id: UUID
    step_index: int
    attempt: int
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


class ChainVerifyResponse(StrictModel):
    run_id: UUID
    valid: bool
    step_count: int
    head_hash: str
    first_invalid_step_index: int | None = None
    reason: str | None = None


class CassetteEntryCreateRequest(StrictModel):
    entry_type: str = Field(min_length=1, max_length=32)
    canonical_request_hash: str = Field(min_length=64, max_length=64)
    sequence_num: int = Field(default=0, ge=0)
    matcher_metadata_json: dict[str, Any]
    response_payload_json: dict[str, Any]
    recorded_latency_ms: int = Field(default=0, ge=0)


class CassetteCreateRequest(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    source_run_id: UUID | None = None
    entries: list[CassetteEntryCreateRequest] = Field(default_factory=list)


class CassetteManifestResponse(StrictModel):
    id: UUID
    name: str
    source_run_id: UUID | None
    content_sha256: str
    signature_hmac: str | None
    redaction_version: str
    entry_count: int
    created_at: datetime


class CassetteEntryResponse(StrictModel):
    id: UUID
    cassette_id: UUID
    entry_type: str
    canonical_request_hash: str
    sequence_num: int
    matcher_metadata_json: dict[str, Any]
    response_payload_json: dict[str, Any]
    recorded_latency_ms: int
    entry_sha256: str
    created_at: datetime


class CassetteVerifyResponse(StrictModel):
    cassette_id: UUID
    valid: bool
    entry_count: int
    content_sha256_valid: bool
    signature_valid: bool | None
    reason: str | None = None
