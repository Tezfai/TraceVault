"""Phase 2 cassettes and cassette_entries tables with append-only immutability enforcement.

Revision ID: 0002_phase2_cassettes
Revises: 0001_phase1_core_tables
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_phase2_cassettes"
down_revision: str | Sequence[str] | None = "0001_phase1_core_tables"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "cassettes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "source_run_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("runs.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("signature_hmac", sa.String(length=64), nullable=True),
        sa.Column("redaction_version", sa.String(length=32), nullable=False, server_default="v1"),
        sa.Column("entry_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_cassettes_name_created", "cassettes", ["name", "created_at"])

    op.create_table(
        "cassette_entries",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "cassette_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("cassettes.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("entry_type", sa.String(length=32), nullable=False),
        sa.Column("canonical_request_hash", sa.String(length=64), nullable=False),
        sa.Column("sequence_num", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("matcher_metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("response_payload_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("recorded_latency_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("entry_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "cassette_id",
            "entry_type",
            "canonical_request_hash",
            "sequence_num",
            name="uq_cassette_entries_key_seq",
        ),
    )
    op.create_index(
        "ix_cassette_entries_lookup",
        "cassette_entries",
        ["cassette_id", "entry_type", "canonical_request_hash", "sequence_num"],
    )

    # Enforce append-only immutability on cassettes and cassette_entries via trigger and roles.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_cassette_mutation()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only; % operations are forbidden', TG_TABLE_NAME, TG_OP;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_cassettes_immutable
        BEFORE UPDATE OR DELETE ON cassettes
        FOR EACH ROW
        EXECUTE FUNCTION prevent_cassette_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_cassette_entries_immutable
        BEFORE UPDATE OR DELETE ON cassette_entries
        FOR EACH ROW
        EXECUTE FUNCTION prevent_cassette_mutation();
        """
    )
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracevault_app') THEN
                REVOKE ALL ON cassettes, cassette_entries FROM tracevault_app;
                GRANT SELECT, INSERT ON cassettes, cassette_entries TO tracevault_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracevault_readonly') THEN
                GRANT SELECT ON cassettes, cassette_entries TO tracevault_readonly;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_cassette_entries_immutable ON cassette_entries;")
    op.execute("DROP TRIGGER IF EXISTS trg_cassettes_immutable ON cassettes;")
    op.execute("DROP FUNCTION IF EXISTS prevent_cassette_mutation();")
    op.drop_index("ix_cassette_entries_lookup", table_name="cassette_entries")
    op.drop_table("cassette_entries")
    op.drop_index("ix_cassettes_name_created", table_name="cassettes")
    op.drop_table("cassettes")
