"""Strict Pydantic v2 request/response contracts for TraceVault Phase 1 API."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict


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
