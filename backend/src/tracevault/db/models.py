"""Phase 1 authoritative ORM models: workflows, runs, append-only trace_steps, run_checkpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tracevault.db.base import Base


class WorkflowModel(Base):
    __tablename__ = "workflows"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    adapter_type: Mapped[str] = mapped_column(String(64), nullable=False, default="native")
    git_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    config_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    runs: Mapped[list[RunModel]] = relationship(back_populates="workflow")

    __table_args__ = (
        UniqueConstraint("name", "config_hash", name="uq_workflows_name_config_hash"),
    )


class RunModel(Base):
    __tablename__ = "runs"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    workflow_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("workflows.id", ondelete="RESTRICT"), nullable=False
    )
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    parent_run_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("runs.id", ondelete="RESTRICT"), nullable=True
    )
    fork_step_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    seed: Mapped[int] = mapped_column(Integer, nullable=False)
    virtual_clock_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    input_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    final_output_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    total_tokens_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_tokens_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    workflow: Mapped[WorkflowModel] = relationship(back_populates="runs")
    steps: Mapped[list[TraceStepModel]] = relationship(
        back_populates="run", order_by="TraceStepModel.step_index"
    )
    checkpoints: Mapped[list[RunCheckpointModel]] = relationship(
        back_populates="run", order_by="RunCheckpointModel.step_index"
    )

    __table_args__ = (Index("ix_runs_workflow_started", "workflow_id", "started_at"),)


class TraceStepModel(Base):
    """Append-only, hash-chained execution step ledger.

    Immutability is enforced in PostgreSQL by both role permissions
    (REVOKE UPDATE, DELETE on tracevault_app) and a BEFORE UPDATE OR DELETE trigger.
    """

    __tablename__ = "trace_steps"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("runs.id", ondelete="RESTRICT"), nullable=False
    )
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    parent_step_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("trace_steps.id", ondelete="RESTRICT"), nullable=True
    )
    step_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_name: Mapped[str] = mapped_column(String(200), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(64), nullable=False)
    request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    response_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    request_redacted_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    response_redacted_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    model_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    system_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tokens_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    redaction_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    prev_step_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    step_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    run: Mapped[RunModel] = relationship(back_populates="steps")

    __table_args__ = (
        UniqueConstraint("run_id", "step_index", "attempt", name="uq_trace_steps_run_step_attempt"),
        Index("ix_trace_steps_run_order", "run_id", "step_index", "attempt"),
    )


class RunCheckpointModel(Base):
    __tablename__ = "run_checkpoints"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    run_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("runs.id", ondelete="RESTRICT"), nullable=False
    )
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    state_blob_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    runtime_state_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    virtual_clock_iso: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    run: Mapped[RunModel] = relationship(back_populates="checkpoints")

    __table_args__ = (UniqueConstraint("run_id", "step_index", name="uq_run_checkpoints_run_step"),)


class CassetteModel(Base):
    """Immutable, content-addressed, optionally HMAC-signed cassette manifest."""

    __tablename__ = "cassettes"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    source_run_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("runs.id", ondelete="RESTRICT"), nullable=True
    )
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_hmac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    redaction_version: Mapped[str] = mapped_column(String(32), nullable=False, default="v1")
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    entries: Mapped[list[CassetteEntryModel]] = relationship(
        back_populates="cassette",
        order_by=(
            "(CassetteEntryModel.entry_type, "
            "CassetteEntryModel.canonical_request_hash, "
            "CassetteEntryModel.sequence_num)"
        ),
    )

    __table_args__ = (Index("ix_cassettes_name_created", "name", "created_at"),)


class CassetteEntryModel(Base):
    """Append-only canonical request/response entry within a cassette."""

    __tablename__ = "cassette_entries"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    cassette_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("cassettes.id", ondelete="RESTRICT"), nullable=False
    )
    entry_type: Mapped[str] = mapped_column(String(32), nullable=False)
    canonical_request_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    sequence_num: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    matcher_metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    response_payload_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    recorded_latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    entry_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    cassette: Mapped[CassetteModel] = relationship(back_populates="entries")

    __table_args__ = (
        UniqueConstraint(
            "cassette_id",
            "entry_type",
            "canonical_request_hash",
            "sequence_num",
            name="uq_cassette_entries_key_seq",
        ),
        Index(
            "ix_cassette_entries_lookup",
            "cassette_id",
            "entry_type",
            "canonical_request_hash",
            "sequence_num",
        ),
    )
