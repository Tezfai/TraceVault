"""Signed content-addressed cassette manifests, entries, JSONL I/O, and store protocol."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID, uuid4

from tracevault.gateway.canonicalizer import canonical_sha256, canonicalize_json

REDACTION_VERSION = "v1"


@dataclass(frozen=True)
class CassetteEntryRecord:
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


@dataclass(frozen=True)
class CassetteManifestRecord:
    id: UUID
    name: str
    source_run_id: UUID | None
    content_sha256: str
    signature_hmac: str | None
    redaction_version: str
    entry_count: int
    created_at: datetime


@dataclass(frozen=True)
class CassetteBundle:
    manifest: CassetteManifestRecord
    entries: tuple[CassetteEntryRecord, ...]


@dataclass(frozen=True)
class CassetteVerificationResult:
    cassette_id: UUID
    valid: bool
    entry_count: int
    content_sha256_valid: bool
    signature_valid: bool | None
    reason: str | None = None


def compute_entry_sha256(
    *,
    entry_type: str,
    canonical_request_hash: str,
    sequence_num: int,
    matcher_metadata_json: dict[str, Any],
    response_payload_json: dict[str, Any],
    recorded_latency_ms: int,
) -> str:
    """Compute content-addressed SHA-256 digest of a single cassette entry."""
    return canonical_sha256(
        {
            "entry_type": entry_type,
            "canonical_request_hash": canonical_request_hash,
            "sequence_num": sequence_num,
            "matcher_metadata_json": matcher_metadata_json,
            "response_payload_json": response_payload_json,
            "recorded_latency_ms": recorded_latency_ms,
        }
    )


def compute_content_sha256(entries: Sequence[CassetteEntryRecord]) -> str:
    """Compute aggregate SHA-256 digest across ordered cassette entry digests."""
    ordered = sorted(
        entries,
        key=lambda e: (e.entry_type, e.canonical_request_hash, e.sequence_num, e.entry_sha256),
    )
    return canonical_sha256([entry.entry_sha256 for entry in ordered])


def sign_manifest_hmac(
    *,
    cassette_id: UUID,
    name: str,
    source_run_id: UUID | None,
    content_sha256: str,
    redaction_version: str,
    entry_count: int,
    signing_key: str,
) -> str:
    """Compute HMAC-SHA256 signature over the canonical cassette manifest payload."""
    canonical = canonicalize_json(
        {
            "id": str(cassette_id),
            "name": name,
            "source_run_id": str(source_run_id) if source_run_id is not None else None,
            "content_sha256": content_sha256,
            "redaction_version": redaction_version,
            "entry_count": entry_count,
        }
    )
    return hmac.new(
        signing_key.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def build_cassette_bundle(
    *,
    name: str,
    entries: Sequence[CassetteEntryRecord],
    cassette_id: UUID | None = None,
    source_run_id: UUID | None = None,
    signing_key: str | None = None,
    redaction_version: str = REDACTION_VERSION,
) -> CassetteBundle:
    """Finalize an immutable, content-addressed, optionally HMAC-signed cassette bundle."""
    resolved_id = cassette_id or uuid4()
    normalized_entries = tuple(
        CassetteEntryRecord(
            id=e.id,
            cassette_id=resolved_id,
            entry_type=e.entry_type,
            canonical_request_hash=e.canonical_request_hash,
            sequence_num=e.sequence_num,
            matcher_metadata_json=dict(e.matcher_metadata_json),
            response_payload_json=dict(e.response_payload_json),
            recorded_latency_ms=e.recorded_latency_ms,
            entry_sha256=compute_entry_sha256(
                entry_type=e.entry_type,
                canonical_request_hash=e.canonical_request_hash,
                sequence_num=e.sequence_num,
                matcher_metadata_json=e.matcher_metadata_json,
                response_payload_json=e.response_payload_json,
                recorded_latency_ms=e.recorded_latency_ms,
            ),
            created_at=e.created_at,
        )
        for e in entries
    )
    content_sha = compute_content_sha256(normalized_entries)
    signature = (
        sign_manifest_hmac(
            cassette_id=resolved_id,
            name=name,
            source_run_id=source_run_id,
            content_sha256=content_sha,
            redaction_version=redaction_version,
            entry_count=len(normalized_entries),
            signing_key=signing_key,
        )
        if signing_key
        else None
    )
    manifest = CassetteManifestRecord(
        id=resolved_id,
        name=name,
        source_run_id=source_run_id,
        content_sha256=content_sha,
        signature_hmac=signature,
        redaction_version=redaction_version,
        entry_count=len(normalized_entries),
        created_at=datetime.now(UTC),
    )
    return CassetteBundle(manifest=manifest, entries=normalized_entries)


def verify_cassette_bundle(
    bundle: CassetteBundle,
    *,
    signing_key: str | None = None,
    require_signature: bool = False,
) -> CassetteVerificationResult:
    """Verify entry digests, manifest content_sha256, entry count, and HMAC signature."""
    manifest = bundle.manifest
    if len(bundle.entries) != manifest.entry_count:
        return CassetteVerificationResult(
            cassette_id=manifest.id,
            valid=False,
            entry_count=len(bundle.entries),
            content_sha256_valid=False,
            signature_valid=None,
            reason=(
                f"entry_count mismatch: manifest={manifest.entry_count}, "
                f"actual={len(bundle.entries)}"
            ),
        )

    for idx, entry in enumerate(bundle.entries):
        if entry.cassette_id != manifest.id:
            return CassetteVerificationResult(
                cassette_id=manifest.id,
                valid=False,
                entry_count=len(bundle.entries),
                content_sha256_valid=False,
                signature_valid=None,
                reason=f"entry {idx} cassette_id mismatch",
            )
        recomputed_entry = compute_entry_sha256(
            entry_type=entry.entry_type,
            canonical_request_hash=entry.canonical_request_hash,
            sequence_num=entry.sequence_num,
            matcher_metadata_json=entry.matcher_metadata_json,
            response_payload_json=entry.response_payload_json,
            recorded_latency_ms=entry.recorded_latency_ms,
        )
        if not hmac.compare_digest(entry.entry_sha256, recomputed_entry):
            return CassetteVerificationResult(
                cassette_id=manifest.id,
                valid=False,
                entry_count=len(bundle.entries),
                content_sha256_valid=False,
                signature_valid=None,
                reason=f"entry {idx} digest tampered or corrupted",
            )

    recomputed_content = compute_content_sha256(bundle.entries)
    if not hmac.compare_digest(manifest.content_sha256, recomputed_content):
        return CassetteVerificationResult(
            cassette_id=manifest.id,
            valid=False,
            entry_count=len(bundle.entries),
            content_sha256_valid=False,
            signature_valid=None,
            reason="manifest content_sha256 mismatch",
        )

    sig_valid: bool | None = None
    if require_signature and not manifest.signature_hmac:
        return CassetteVerificationResult(
            cassette_id=manifest.id,
            valid=False,
            entry_count=len(bundle.entries),
            content_sha256_valid=True,
            signature_valid=False,
            reason="manifest signature required but missing",
        )
    if manifest.signature_hmac is not None and signing_key is not None:
        expected_sig = sign_manifest_hmac(
            cassette_id=manifest.id,
            name=manifest.name,
            source_run_id=manifest.source_run_id,
            content_sha256=manifest.content_sha256,
            redaction_version=manifest.redaction_version,
            entry_count=manifest.entry_count,
            signing_key=signing_key,
        )
        sig_valid = hmac.compare_digest(manifest.signature_hmac, expected_sig)
        if not sig_valid:
            return CassetteVerificationResult(
                cassette_id=manifest.id,
                valid=False,
                entry_count=len(bundle.entries),
                content_sha256_valid=True,
                signature_valid=False,
                reason="manifest HMAC signature verification failed",
            )
    elif manifest.signature_hmac is not None and require_signature and signing_key is None:
        return CassetteVerificationResult(
            cassette_id=manifest.id,
            valid=False,
            entry_count=len(bundle.entries),
            content_sha256_valid=True,
            signature_valid=False,
            reason="signing_key required to verify manifest signature",
        )

    return CassetteVerificationResult(
        cassette_id=manifest.id,
        valid=True,
        entry_count=len(bundle.entries),
        content_sha256_valid=True,
        signature_valid=sig_valid,
    )


def export_cassette_jsonl(bundle: CassetteBundle, target_path: Path) -> None:
    """Serialize a cassette bundle as canonical JSONL (line 1 = manifest, lines 2..N = entries)."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    m = bundle.manifest
    lines: list[str] = [
        canonicalize_json(
            {
                "kind": "manifest",
                "id": str(m.id),
                "name": m.name,
                "source_run_id": str(m.source_run_id) if m.source_run_id else None,
                "content_sha256": m.content_sha256,
                "signature_hmac": m.signature_hmac,
                "redaction_version": m.redaction_version,
                "entry_count": m.entry_count,
                "created_at": m.created_at,
            }
        )
    ]
    for e in bundle.entries:
        lines.append(
            canonicalize_json(
                {
                    "kind": "entry",
                    "id": str(e.id),
                    "cassette_id": str(e.cassette_id),
                    "entry_type": e.entry_type,
                    "canonical_request_hash": e.canonical_request_hash,
                    "sequence_num": e.sequence_num,
                    "matcher_metadata_json": e.matcher_metadata_json,
                    "response_payload_json": e.response_payload_json,
                    "recorded_latency_ms": e.recorded_latency_ms,
                    "entry_sha256": e.entry_sha256,
                    "created_at": e.created_at,
                }
            )
        )
    target_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _parse_iso_utc(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(UTC)


def import_cassette_jsonl(
    source_path: Path,
    *,
    signing_key: str | None = None,
    verify: bool = True,
    require_signature: bool = False,
) -> CassetteBundle:
    """Load and optionally verify a portable JSONL cassette bundle."""
    raw_lines = [
        line for line in source_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    if not raw_lines:
        raise ValueError(f"Cassette JSONL file is empty: {source_path}")

    first = json.loads(raw_lines[0])
    if first.get("kind") != "manifest":
        raise ValueError("First JSONL line must have kind='manifest'")

    manifest = CassetteManifestRecord(
        id=UUID(first["id"]),
        name=str(first["name"]),
        source_run_id=UUID(first["source_run_id"]) if first.get("source_run_id") else None,
        content_sha256=str(first["content_sha256"]),
        signature_hmac=str(first["signature_hmac"]) if first.get("signature_hmac") else None,
        redaction_version=str(first["redaction_version"]),
        entry_count=int(first["entry_count"]),
        created_at=_parse_iso_utc(str(first["created_at"])),
    )

    entries: list[CassetteEntryRecord] = []
    for raw_line in raw_lines[1:]:
        obj = json.loads(raw_line)
        if obj.get("kind") != "entry":
            raise ValueError(f"Expected kind='entry', got {obj.get('kind')!r}")
        entries.append(
            CassetteEntryRecord(
                id=UUID(obj["id"]),
                cassette_id=UUID(obj["cassette_id"]),
                entry_type=str(obj["entry_type"]),
                canonical_request_hash=str(obj["canonical_request_hash"]),
                sequence_num=int(obj["sequence_num"]),
                matcher_metadata_json=dict(obj["matcher_metadata_json"]),
                response_payload_json=dict(obj["response_payload_json"]),
                recorded_latency_ms=int(obj["recorded_latency_ms"]),
                entry_sha256=str(obj["entry_sha256"]),
                created_at=_parse_iso_utc(str(obj["created_at"])),
            )
        )

    bundle = CassetteBundle(manifest=manifest, entries=tuple(entries))
    if verify:
        result = verify_cassette_bundle(
            bundle,
            signing_key=signing_key,
            require_signature=require_signature,
        )
        if not result.valid:
            raise ValueError(f"Cassette integrity check failed: {result.reason}")
    return bundle


class CassetteStore(Protocol):
    async def save_cassette(self, bundle: CassetteBundle) -> CassetteBundle: ...

    async def get_cassette(self, cassette_id: UUID) -> CassetteBundle | None: ...

    async def list_cassettes(self, *, limit: int = 50) -> list[CassetteManifestRecord]: ...


class InMemoryCassetteStore:
    """Append-only in-memory CassetteStore for deterministic unit tests."""

    def __init__(self) -> None:
        self._bundles: dict[UUID, CassetteBundle] = {}

    async def save_cassette(self, bundle: CassetteBundle) -> CassetteBundle:
        if bundle.manifest.id in self._bundles:
            raise ValueError(f"Cassette {bundle.manifest.id} already exists (immutable)")
        self._bundles[bundle.manifest.id] = bundle
        return bundle

    async def get_cassette(self, cassette_id: UUID) -> CassetteBundle | None:
        return self._bundles.get(cassette_id)

    async def list_cassettes(self, *, limit: int = 50) -> list[CassetteManifestRecord]:
        ordered = sorted(
            (b.manifest for b in self._bundles.values()),
            key=lambda m: m.created_at,
            reverse=True,
        )
        return ordered[:limit]
