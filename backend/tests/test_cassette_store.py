"""Unit tests for content-addressed, HMAC-signed cassette bundles and JSONL I/O."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from tracevault.gateway.cassette import (
    CassetteBundle,
    CassetteEntryRecord,
    build_cassette_bundle,
    export_cassette_jsonl,
    import_cassette_jsonl,
    verify_cassette_bundle,
)
from tracevault.gateway.fingerprint import EntryType, canonicalize_tool_request


def _make_entry(query: str, answer: str, seq: int = 0) -> CassetteEntryRecord:
    req = canonicalize_tool_request(EntryType.SEARCH, "web_search", {"query": query})
    return CassetteEntryRecord(
        id=uuid4(),
        cassette_id=uuid4(),
        entry_type=EntryType.SEARCH.value,
        canonical_request_hash=req.canonical_hash,
        sequence_num=seq,
        matcher_metadata_json=req.canonical_payload,
        response_payload_json={"answer": answer},
        recorded_latency_ms=14,
        entry_sha256="",
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
    )


def test_signed_cassette_jsonl_roundtrip_and_verification(tmp_path: Path) -> None:
    signing_key = "test-cassette-hmac-signing-key-0123456789abcdef"
    bundle = build_cassette_bundle(
        name="wiki_dev_suite",
        entries=[_make_entry("Ada Lovelace", "First programmer", seq=0)],
        signing_key=signing_key,
    )
    verified = verify_cassette_bundle(bundle, signing_key=signing_key, require_signature=True)
    assert verified.valid is True
    assert verified.content_sha256_valid is True
    assert verified.signature_valid is True
    assert verified.entry_count == 1

    cassette_file = tmp_path / "wiki_dev.cassette.jsonl"
    export_cassette_jsonl(bundle, cassette_file)

    loaded = import_cassette_jsonl(
        cassette_file,
        signing_key=signing_key,
        verify=True,
        require_signature=True,
    )
    assert loaded.manifest.id == bundle.manifest.id
    assert loaded.manifest.content_sha256 == bundle.manifest.content_sha256
    assert loaded.manifest.signature_hmac == bundle.manifest.signature_hmac
    assert len(loaded.entries) == 1
    assert loaded.entries[0].response_payload_json == {"answer": "First programmer"}


def test_tampered_cassette_and_wrong_signature_fail_verification(tmp_path: Path) -> None:
    signing_key = "correct-signing-key-0123456789abcdef"
    bundle = build_cassette_bundle(
        name="tamper_test",
        entries=[_make_entry("q1", "original")],
        signing_key=signing_key,
    )

    # 1. Wrong signing key fails verification.
    wrong_key_res = verify_cassette_bundle(bundle, signing_key="wrong-key")
    assert wrong_key_res.valid is False
    assert wrong_key_res.signature_valid is False

    # 2. Tampering a response payload invalidates entry_sha256.
    tampered_entry = CassetteEntryRecord(
        **{**bundle.entries[0].__dict__, "response_payload_json": {"answer": "mutated"}}
    )
    tampered_bundle = CassetteBundle(manifest=bundle.manifest, entries=(tampered_entry,))
    tampered_res = verify_cassette_bundle(tampered_bundle, signing_key=signing_key)
    assert tampered_res.valid is False
    assert tampered_res.content_sha256_valid is False

    # 3. Tampering JSONL file on disk is rejected by import_cassette_jsonl.
    cassette_file = tmp_path / "tampered.cassette.jsonl"
    export_cassette_jsonl(bundle, cassette_file)
    cassette_file.write_text(
        cassette_file.read_text(encoding="utf-8").replace("original", "hacked"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="integrity check failed"):
        import_cassette_jsonl(cassette_file, signing_key=signing_key, verify=True)
