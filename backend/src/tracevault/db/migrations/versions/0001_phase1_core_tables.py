"""Phase 1 core tables and append-only immutability enforcement for trace_steps.

Revision ID: 0001_phase1_core_tables
Revises: None
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_phase1_core_tables"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "workflows",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("adapter_type", sa.String(length=64), nullable=False, server_default="native"),
        sa.Column("git_sha", sa.String(length=64), nullable=True),
        sa.Column("config_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("name", "config_hash", name="uq_workflows_name_config_hash"),
    )

    op.create_table(
        "runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "workflow_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("workflows.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("mode", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column(
            "parent_run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("runs.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("fork_step_index", sa.Integer(), nullable=True),
        sa.Column("seed", sa.Integer(), nullable=False),
        sa.Column("virtual_clock_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("input_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("final_output_json", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("error_message", sa.String(length=1024), nullable=True),
        sa.Column("total_tokens_in", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_tokens_out", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_latency_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_runs_workflow_started", "runs", ["workflow_id", "started_at"])

    op.create_table(
        "trace_steps",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("runs.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("attempt", sa.Integer(), nullable=False, server_default="1"),
        sa.Column(
            "parent_step_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("trace_steps.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("step_type", sa.String(length=32), nullable=False),
        sa.Column("target_name", sa.String(length=200), nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("request_hash", sa.String(length=64), nullable=False),
        sa.Column("response_hash", sa.String(length=64), nullable=False),
        sa.Column("request_redacted_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "response_redacted_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False
        ),
        sa.Column("model_id", sa.String(length=128), nullable=True),
        sa.Column("system_fingerprint", sa.String(length=128), nullable=True),
        sa.Column("tokens_in", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("tokens_out", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("latency_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("redaction_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("prev_step_hash", sa.String(length=64), nullable=False),
        sa.Column("step_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "run_id", "step_index", "attempt", name="uq_trace_steps_run_step_attempt"
        ),
    )
    op.create_index("ix_trace_steps_run_order", "trace_steps", ["run_id", "step_index", "attempt"])

    op.create_table(
        "run_checkpoints",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("runs.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("state_blob_sha256", sa.String(length=64), nullable=False),
        sa.Column("runtime_state_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("virtual_clock_iso", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("run_id", "step_index", name="uq_run_checkpoints_run_step"),
    )

    # Enforce append-only immutability on trace_steps via trigger AND role revocation.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_trace_steps_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'trace_steps is append-only; % operations are forbidden', TG_OP;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_trace_steps_immutable
        BEFORE UPDATE OR DELETE ON trace_steps
        FOR EACH ROW
        EXECUTE FUNCTION prevent_trace_steps_mutation();
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracevault_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON workflows, runs, run_checkpoints
                    TO tracevault_app;
                REVOKE ALL ON trace_steps FROM tracevault_app;
                GRANT SELECT, INSERT ON trace_steps TO tracevault_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracevault_readonly') THEN
                GRANT SELECT ON workflows, runs, trace_steps, run_checkpoints
                    TO tracevault_readonly;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_trace_steps_immutable ON trace_steps;")
    op.execute("DROP FUNCTION IF EXISTS prevent_trace_steps_mutation();")
    op.drop_table("run_checkpoints")
    op.drop_index("ix_trace_steps_run_order", table_name="trace_steps")
    op.drop_table("trace_steps")
    op.drop_index("ix_runs_workflow_started", table_name="runs")
    op.drop_table("runs")
    op.drop_table("workflows")
