"""PostgreSQL implementation of CassetteStore backed by Alembic migration 0002."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import select

from tracevault.db.models import CassetteEntryModel, CassetteModel
from tracevault.db.session import DatabaseManager
from tracevault.gateway.cassette import (
    CassetteBundle,
    CassetteEntryRecord,
    CassetteManifestRecord,
)


def _manifest_to_record(model: CassetteModel) -> CassetteManifestRecord:
    return CassetteManifestRecord(
        id=model.id,
        name=model.name,
        source_run_id=model.source_run_id,
        content_sha256=model.content_sha256,
        signature_hmac=model.signature_hmac,
        redaction_version=model.redaction_version,
        entry_count=model.entry_count,
        created_at=model.created_at,
    )


def _entry_to_record(model: CassetteEntryModel) -> CassetteEntryRecord:
    return CassetteEntryRecord(
        id=model.id,
        cassette_id=model.cassette_id,
        entry_type=model.entry_type,
        canonical_request_hash=model.canonical_request_hash,
        sequence_num=model.sequence_num,
        matcher_metadata_json=dict(model.matcher_metadata_json),
        response_payload_json=dict(model.response_payload_json),
        recorded_latency_ms=model.recorded_latency_ms,
        entry_sha256=model.entry_sha256,
        created_at=model.created_at,
    )


class PostgresCassetteStore:
    """Authoritative append-only PostgreSQL store for immutable signed cassettes."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    async def save_cassette(self, bundle: CassetteBundle) -> CassetteBundle:
        m = bundle.manifest
        async with self._db.session() as session:
            manifest_model = CassetteModel(
                id=m.id,
                name=m.name,
                source_run_id=m.source_run_id,
                content_sha256=m.content_sha256,
                signature_hmac=m.signature_hmac,
                redaction_version=m.redaction_version,
                entry_count=m.entry_count,
                created_at=m.created_at,
            )
            session.add(manifest_model)
            entry_models = [
                CassetteEntryModel(
                    id=e.id,
                    cassette_id=m.id,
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
            session.add_all(entry_models)
            await session.commit()
            await session.refresh(manifest_model)
            return CassetteBundle(
                manifest=_manifest_to_record(manifest_model),
                entries=tuple(_entry_to_record(em) for em in entry_models),
            )

    async def get_cassette(self, cassette_id: UUID) -> CassetteBundle | None:
        async with self._db.session() as session:
            manifest_model = await session.get(CassetteModel, cassette_id)
            if manifest_model is None:
                return None
            stmt = (
                select(CassetteEntryModel)
                .where(CassetteEntryModel.cassette_id == cassette_id)
                .order_by(
                    CassetteEntryModel.entry_type.asc(),
                    CassetteEntryModel.canonical_request_hash.asc(),
                    CassetteEntryModel.sequence_num.asc(),
                )
            )
            rows = (await session.execute(stmt)).scalars().all()
            return CassetteBundle(
                manifest=_manifest_to_record(manifest_model),
                entries=tuple(_entry_to_record(r) for r in rows),
            )

    async def list_cassettes(self, *, limit: int = 50) -> list[CassetteManifestRecord]:
        async with self._db.session() as session:
            stmt = select(CassetteModel).order_by(CassetteModel.created_at.desc()).limit(limit)
            rows = (await session.execute(stmt)).scalars().all()
            return [_manifest_to_record(r) for r in rows]
