"""Hermetic Mock Gateway with FIFO replay queues, fail-closed misses, and httpx transport."""

from __future__ import annotations

import base64
import inspect
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import httpx
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, ConfigDict

from tracevault.config.settings import MockGatewayMode
from tracevault.gateway.cassette import (
    CassetteBundle,
    CassetteEntryRecord,
    build_cassette_bundle,
    compute_entry_sha256,
)
from tracevault.gateway.fingerprint import (
    VOLATILE_OR_SECRET_HEADERS,
    EntryType,
    canonicalize_http_request,
    canonicalize_tool_request,
)
from tracevault.gateway.ssrf import DNSResolver, SSRFViolationError, safe_fetch_http
from tracevault.redaction.redactor import RedactionPipeline


class MockGatewayError(Exception):
    """Base exception for Hermetic Mock Gateway errors."""


class MockGatewayPassthroughDisabledError(MockGatewayError):
    """Raised when MockGatewayMode is PASSTHROUGH_DISABLED."""


class MockGatewayMissError(MockGatewayError):
    """Fail-closed divergence raised when replay mode encounters an unrecorded request."""

    def __init__(
        self,
        *,
        entry_type: str,
        canonical_request_hash: str,
        sequence_num: int,
        actual_request: dict[str, Any],
        nearest_candidate: dict[str, Any] | None = None,
        diff_summary: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.entry_type = entry_type
        self.canonical_request_hash = canonical_request_hash
        self.sequence_num = sequence_num
        self.actual_request = actual_request
        self.nearest_candidate = nearest_candidate
        self.diff_summary = diff_summary
        detail = (
            f"MockGateway strict replay miss for {entry_type} "
            f"(hash={canonical_request_hash[:12]}, seq={sequence_num})"
        )
        if diff_summary:
            detail += f"; nearest diff={diff_summary}"
        super().__init__(detail)


@dataclass(frozen=True)
class GatewayHttpResponse:
    status_code: int
    headers: dict[str, str]
    body_text: str | None
    body_base64: str | None
    latency_ms: int
    from_cassette: bool

    def body_bytes(self) -> bytes:
        if self.body_base64 is not None:
            return base64.b64decode(self.body_base64.encode("ascii"))
        if self.body_text is not None:
            return self.body_text.encode("utf-8")
        return b""


def _compute_flat_diff(
    expected: dict[str, Any], actual: dict[str, Any], prefix: str = ""
) -> dict[str, dict[str, Any]]:
    diffs: dict[str, dict[str, Any]] = {}
    all_keys = sorted(set(expected.keys()) | set(actual.keys()))
    for key in all_keys:
        path = f"{prefix}.{key}" if prefix else key
        in_exp = key in expected
        in_act = key in actual
        if not in_exp:
            diffs[path] = {"expected": None, "actual": actual[key]}
        elif not in_act:
            diffs[path] = {"expected": expected[key], "actual": None}
        elif expected[key] != actual[key]:
            if isinstance(expected[key], dict) and isinstance(actual[key], dict):
                diffs.update(_compute_flat_diff(expected[key], actual[key], prefix=path))
            else:
                diffs[path] = {"expected": expected[key], "actual": actual[key]}
    return diffs


def _find_nearest_candidate(
    entry_type: str,
    actual_request: dict[str, Any],
    candidates: Sequence[CassetteEntryRecord],
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]] | None]:
    same_type = [c for c in candidates if c.entry_type == entry_type]
    if not same_type:
        return None, None

    best_meta: dict[str, Any] | None = None
    best_diff: dict[str, dict[str, Any]] | None = None
    best_score: tuple[int, int] = (-1, 10**9)

    for candidate in same_type:
        meta = candidate.matcher_metadata_json
        diff = _compute_flat_diff(meta, actual_request)
        shared_equal = sum(1 for k in actual_request if k in meta and meta[k] == actual_request[k])
        score = (shared_equal, -len(diff))
        if best_meta is None or score > best_score:
            best_score = score
            best_meta = meta
            best_diff = diff

    return best_meta, best_diff


class MockGateway:
    """Hermetic record/replay boundary for external HTTP, search, wiki, and tool calls."""

    def __init__(
        self,
        *,
        mode: MockGatewayMode = MockGatewayMode.REPLAY_STRICT,
        cassette: CassetteBundle | None = None,
        fail_on_miss: bool = True,
        allowlist_hosts: Sequence[str] = (),
        allow_private_ips: bool = False,
        redactor: RedactionPipeline | None = None,
        resolver: DNSResolver | None = None,
        live_http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._mode = mode
        self._fail_on_miss = fail_on_miss
        self._allowlist_hosts = tuple(h.strip().lower() for h in allowlist_hosts if h.strip())
        self._allow_private_ips = allow_private_ips
        self._redactor = redactor or RedactionPipeline()
        self._resolver = resolver
        self._live_http_client = live_http_client

        self._replay_queues: dict[tuple[str, str], list[CassetteEntryRecord]] = {}
        self._replay_cursors: dict[tuple[str, str], int] = {}
        self._all_replay_entries: list[CassetteEntryRecord] = []

        self._recorded_entries: list[CassetteEntryRecord] = []
        self._record_cursors: dict[tuple[str, str], int] = {}
        self._recording_cassette_id: UUID = uuid4()

        self.cache_hits = 0
        self.cache_misses = 0
        self.live_calls = 0

        if cassette is not None:
            self.load_cassette(cassette)

    @property
    def mode(self) -> MockGatewayMode:
        return self._mode

    def load_cassette(self, cassette: CassetteBundle) -> None:
        self._replay_queues.clear()
        self._replay_cursors.clear()
        self._all_replay_entries = list(cassette.entries)
        ordered = sorted(cassette.entries, key=lambda e: (e.sequence_num, e.created_at))
        for entry in ordered:
            key = (entry.entry_type, entry.canonical_request_hash)
            self._replay_queues.setdefault(key, []).append(entry)

    def reset_cursors(self) -> None:
        self._replay_cursors.clear()

    def _lookup_replay(self, entry_type: str, canonical_hash: str) -> CassetteEntryRecord | None:
        key = (entry_type, canonical_hash)
        queue = self._replay_queues.get(key)
        if not queue:
            return None
        cursor = self._replay_cursors.get(key, 0)
        if cursor >= len(queue):
            return None
        self._replay_cursors[key] = cursor + 1
        return queue[cursor]

    def _append_recorded_entry(
        self,
        *,
        entry_type: str,
        canonical_hash: str,
        matcher_metadata: dict[str, Any],
        response_payload: dict[str, Any],
        latency_ms: int,
    ) -> CassetteEntryRecord:
        key = (entry_type, canonical_hash)
        seq = self._record_cursors.get(key, 0)
        self._record_cursors[key] = seq + 1

        redacted_resp = self._redactor.redact(response_payload).payload
        resp_dict = (
            dict(redacted_resp) if isinstance(redacted_resp, dict) else {"value": redacted_resp}
        )
        entry_sha = compute_entry_sha256(
            entry_type=entry_type,
            canonical_request_hash=canonical_hash,
            sequence_num=seq,
            matcher_metadata_json=matcher_metadata,
            response_payload_json=resp_dict,
            recorded_latency_ms=latency_ms,
        )
        entry = CassetteEntryRecord(
            id=uuid4(),
            cassette_id=self._recording_cassette_id,
            entry_type=entry_type,
            canonical_request_hash=canonical_hash,
            sequence_num=seq,
            matcher_metadata_json=matcher_metadata,
            response_payload_json=resp_dict,
            recorded_latency_ms=latency_ms,
            entry_sha256=entry_sha,
            created_at=datetime.now(UTC),
        )
        self._recorded_entries.append(entry)
        return entry

    def _raise_miss(self, entry_type: str, canonical_hash: str, payload: dict[str, Any]) -> None:
        self.cache_misses += 1
        key = (entry_type, canonical_hash)
        seq = self._replay_cursors.get(key, 0)
        nearest, diff = _find_nearest_candidate(entry_type, payload, self._all_replay_entries)
        raise MockGatewayMissError(
            entry_type=entry_type,
            canonical_request_hash=canonical_hash,
            sequence_num=seq,
            actual_request=payload,
            nearest_candidate=nearest,
            diff_summary=diff,
        )

    async def handle_http(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | Mapping[str, Any] | None = None,
    ) -> GatewayHttpResponse:
        if self._mode == MockGatewayMode.PASSTHROUGH_DISABLED:
            raise MockGatewayPassthroughDisabledError(
                "MockGateway is in PASSTHROUGH_DISABLED mode; all external HTTP calls are blocked"
            )

        canonical = canonicalize_http_request(
            method,
            url,
            headers=headers,
            body=body,
            redactor=self._redactor,
        )

        if self._mode in {MockGatewayMode.REPLAY_STRICT, MockGatewayMode.RECORD_MISSING}:
            hit = self._lookup_replay(EntryType.HTTP.value, canonical.canonical_hash)
            if hit is not None:
                self.cache_hits += 1
                resp = hit.response_payload_json
                return GatewayHttpResponse(
                    status_code=int(resp["status_code"]),
                    headers=dict(resp.get("headers", {})),
                    body_text=resp.get("body_text"),
                    body_base64=resp.get("body_base64"),
                    latency_ms=hit.recorded_latency_ms,
                    from_cassette=True,
                )
            if self._mode == MockGatewayMode.REPLAY_STRICT or self._fail_on_miss:
                if self._mode == MockGatewayMode.REPLAY_STRICT:
                    self._raise_miss(
                        EntryType.HTTP.value,
                        canonical.canonical_hash,
                        canonical.canonical_payload,
                    )

        # Record mode live fetch protected by allowlist + SSRF checks.
        body_bytes: bytes | None
        if body is None:
            body_bytes = None
        elif isinstance(body, bytes):
            body_bytes = body
        elif isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            import json

            body_bytes = json.dumps(dict(body)).encode("utf-8")

        started = time.perf_counter()
        self.live_calls += 1
        response = await safe_fetch_http(
            method,
            url,
            headers=headers,
            body=body_bytes,
            allowlist_hosts=self._allowlist_hosts,
            allow_private_ips=self._allow_private_ips,
            resolver=self._resolver,
            client=self._live_http_client,
        )
        latency_ms = int((time.perf_counter() - started) * 1000)

        sanitized_headers: dict[str, str] = {}
        for h_key, h_val in response.headers.items():
            if h_key.lower() in VOLATILE_OR_SECRET_HEADERS:
                continue
            sanitized_headers[h_key.lower()] = self._redactor.redact_text(h_val)

        raw_bytes = response.content
        body_text: str | None = None
        body_base64: str | None = None
        try:
            body_text = self._redactor.redact_text(raw_bytes.decode("utf-8"))
        except UnicodeDecodeError:
            body_base64 = base64.b64encode(raw_bytes).decode("ascii")

        response_payload: dict[str, Any] = {
            "status_code": response.status_code,
            "headers": sanitized_headers,
            "body_text": body_text,
            "body_base64": body_base64,
        }
        entry = self._append_recorded_entry(
            entry_type=EntryType.HTTP.value,
            canonical_hash=canonical.canonical_hash,
            matcher_metadata=canonical.canonical_payload,
            response_payload=response_payload,
            latency_ms=latency_ms,
        )
        stored = entry.response_payload_json
        return GatewayHttpResponse(
            status_code=int(stored["status_code"]),
            headers=dict(stored.get("headers", {})),
            body_text=stored.get("body_text"),
            body_base64=stored.get("body_base64"),
            latency_ms=latency_ms,
            from_cassette=False,
        )

    async def handle_tool(
        self,
        entry_type: EntryType,
        target_name: str,
        args: Mapping[str, Any],
        *,
        live_fn: Callable[[dict[str, Any]], Any] | None = None,
    ) -> dict[str, Any]:
        if self._mode == MockGatewayMode.PASSTHROUGH_DISABLED:
            raise MockGatewayPassthroughDisabledError(
                "MockGateway is in PASSTHROUGH_DISABLED mode; all tool calls are blocked"
            )

        canonical = canonicalize_tool_request(
            entry_type,
            target_name,
            args,
            redactor=self._redactor,
        )

        if self._mode in {MockGatewayMode.REPLAY_STRICT, MockGatewayMode.RECORD_MISSING}:
            hit = self._lookup_replay(entry_type.value, canonical.canonical_hash)
            if hit is not None:
                self.cache_hits += 1
                return dict(hit.response_payload_json)
            if self._mode == MockGatewayMode.REPLAY_STRICT:
                self._raise_miss(
                    entry_type.value,
                    canonical.canonical_hash,
                    canonical.canonical_payload,
                )

        if live_fn is None:
            self._raise_miss(
                entry_type.value,
                canonical.canonical_hash,
                canonical.canonical_payload,
            )
            raise AssertionError("unreachable")  # pragma: no cover

        started = time.perf_counter()
        self.live_calls += 1
        raw = live_fn(dict(args))
        result = await raw if inspect.isawaitable(raw) else raw
        latency_ms = int((time.perf_counter() - started) * 1000)

        payload = dict(result) if isinstance(result, Mapping) else {"result": result}
        entry = self._append_recorded_entry(
            entry_type=entry_type.value,
            canonical_hash=canonical.canonical_hash,
            matcher_metadata=canonical.canonical_payload,
            response_payload=payload,
            latency_ms=latency_ms,
        )
        return dict(entry.response_payload_json)

    def finalize_cassette(
        self,
        name: str,
        *,
        source_run_id: UUID | None = None,
        signing_key: str | None = None,
        include_loaded_entries: bool = False,
    ) -> CassetteBundle:
        """Build an immutable, signed CassetteBundle from recorded entries."""
        entries: list[CassetteEntryRecord] = []
        if include_loaded_entries:
            entries.extend(self._all_replay_entries)
        entries.extend(self._recorded_entries)
        return build_cassette_bundle(
            name=name,
            entries=entries,
            cassette_id=self._recording_cassette_id,
            source_run_id=source_run_id,
            signing_key=signing_key,
        )


class TraceVaultHttpTransport(httpx.AsyncBaseTransport):
    """Drop-in httpx async transport routing all HTTP traffic through MockGateway."""

    def __init__(self, gateway: MockGateway) -> None:
        self._gateway = gateway

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        result = await self._gateway.handle_http(
            request.method,
            str(request.url),
            headers=dict(request.headers),
            body=body if body else None,
        )
        resp_headers = dict(result.headers)
        resp_headers["x-tracevault-cache"] = "HIT" if result.from_cassette else "RECORDED"
        return httpx.Response(
            status_code=result.status_code,
            headers=resp_headers,
            content=result.body_bytes(),
            request=request,
        )


class _ProxyHttpPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: str = "GET"
    url: str
    headers: dict[str, str] = {}
    body: dict[str, Any] | str | None = None


class _ProxyToolPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_type: EntryType = EntryType.TOOL
    target_name: str
    args: dict[str, Any] = {}


def create_mock_gateway_app(gateway: MockGateway) -> FastAPI:
    """Create a standalone local HTTP Mock Gateway service (e.g. 127.0.0.1:8010)."""
    app = FastAPI(title="TraceVault Hermetic Mock Gateway", version="0.1.0")

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": gateway.mode.value,
            "cache_hits": gateway.cache_hits,
            "cache_misses": gateway.cache_misses,
            "live_calls": gateway.live_calls,
        }

    @app.post("/v1/mock/http")
    async def proxy_http(payload: _ProxyHttpPayload) -> dict[str, Any]:
        try:
            res = await gateway.handle_http(
                payload.method,
                payload.url,
                headers=payload.headers,
                body=payload.body,
            )
        except MockGatewayMissError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "cassette_miss",
                    "entry_type": exc.entry_type,
                    "canonical_request_hash": exc.canonical_request_hash,
                    "sequence_num": exc.sequence_num,
                    "diff_summary": exc.diff_summary,
                },
            ) from exc
        except SSRFViolationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": "ssrf_blocked", "message": str(exc)},
            ) from exc
        return {
            "status_code": res.status_code,
            "headers": res.headers,
            "body_text": res.body_text,
            "body_base64": res.body_base64,
            "latency_ms": res.latency_ms,
            "from_cassette": res.from_cassette,
        }

    @app.post("/v1/mock/tool")
    async def proxy_tool(payload: _ProxyToolPayload) -> dict[str, Any]:
        try:
            return await gateway.handle_tool(
                payload.entry_type,
                payload.target_name,
                payload.args,
            )
        except MockGatewayMissError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={
                    "error": "cassette_miss",
                    "entry_type": exc.entry_type,
                    "canonical_request_hash": exc.canonical_request_hash,
                    "sequence_num": exc.sequence_num,
                    "diff_summary": exc.diff_summary,
                },
            ) from exc

    return app
