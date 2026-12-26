"""Canonical request fingerprinting for Hermetic Mock Gateway matching.

Strips volatile and credential-bearing headers/query parameters, applies
mandatory pre-persistence redaction, and hashes requests with RFC 8785 (JCS).
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from tracevault.gateway.canonicalizer import canonical_sha256
from tracevault.redaction.redactor import RedactionPipeline


class EntryType(StrEnum):
    HTTP = "http"
    TOOL = "tool"
    SEARCH = "search"
    WIKIPEDIA = "wikipedia"
    CODE = "code"


VOLATILE_OR_SECRET_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "date",
        "x-request-id",
        "x-correlation-id",
        "x-trace-id",
        "traceparent",
        "tracestate",
        "user-agent",
        "host",
        "content-length",
        "connection",
        "accept-encoding",
        "keep-alive",
        "transfer-encoding",
    }
)

ALLOWLISTED_SEMANTIC_HEADERS: frozenset[str] = frozenset(
    {
        "accept",
        "content-type",
    }
)

VOLATILE_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "key",
        "token",
        "access_token",
        "auth",
        "timestamp",
        "ts",
        "nonce",
        "_",
    }
)


@dataclass(frozen=True)
class CanonicalRequest:
    """Redacted, canonicalized request representation and its SHA-256 fingerprint."""

    entry_type: EntryType
    canonical_hash: str
    canonical_payload: dict[str, Any]
    redaction_count: int


def _normalize_authority(scheme: str, hostname: str, port: int | None) -> str:
    host = hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    is_default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port is None or is_default:
        return host
    return f"{host}:{port}"


def _parse_body(body: bytes | str | Mapping[str, Any] | None, content_type: str | None) -> Any:
    if body is None or body == b"" or body == "":
        return None
    if isinstance(body, Mapping):
        return dict(body)
    if isinstance(body, bytes):
        try:
            decoded = body.decode("utf-8")
        except UnicodeDecodeError:
            return {"raw_base64": base64.b64encode(body).decode("ascii")}
        raw_text = decoded
    else:
        raw_text = body

    wants_json = content_type is not None and "json" in content_type.lower()
    stripped = raw_text.strip()
    if wants_json or (stripped.startswith(("{", "[")) and stripped.endswith(("}", "]"))):
        try:
            return json.loads(raw_text)
        except json.JSONDecodeError:
            return raw_text
    return raw_text


def canonicalize_http_request(
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    body: bytes | str | Mapping[str, Any] | None = None,
    extra_allowed_headers: frozenset[str] | None = None,
    extra_ignored_query_params: frozenset[str] | None = None,
    redactor: RedactionPipeline | None = None,
) -> CanonicalRequest:
    """Build a deterministic, redacted RFC 8785 fingerprint for an HTTP request."""
    pipeline = redactor or RedactionPipeline()
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"Unsupported or invalid HTTP URL for canonicalization: {url!r}")

    ignored_params = VOLATILE_QUERY_PARAMS | (extra_ignored_query_params or frozenset())
    filtered_query = sorted(
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in ignored_params
    )

    allowed_headers = ALLOWLISTED_SEMANTIC_HEADERS | (
        frozenset(h.lower() for h in extra_allowed_headers)
        if extra_allowed_headers
        else frozenset()
    )
    filtered_headers: dict[str, str] = {}
    content_type: str | None = None
    if headers:
        for raw_name, raw_val in headers.items():
            lower_name = raw_name.strip().lower()
            if lower_name == "content-type":
                content_type = raw_val.strip()
            if lower_name in VOLATILE_OR_SECRET_HEADERS:
                continue
            if lower_name in allowed_headers:
                filtered_headers[lower_name] = raw_val.strip()

    parsed_body = _parse_body(body, content_type)
    raw_envelope: dict[str, Any] = {
        "entry_type": EntryType.HTTP.value,
        "method": method.strip().upper(),
        "scheme": scheme,
        "authority": _normalize_authority(scheme, parts.hostname, parts.port),
        "path": parts.path or "/",
        "query": [[k, v] for k, v in filtered_query],
        "headers": filtered_headers,
        "body": parsed_body,
    }
    redacted = pipeline.redact(raw_envelope)
    canonical_payload = (
        dict(redacted.payload)
        if isinstance(redacted.payload, dict)
        else {"value": redacted.payload}
    )
    return CanonicalRequest(
        entry_type=EntryType.HTTP,
        canonical_hash=canonical_sha256(canonical_payload),
        canonical_payload=canonical_payload,
        redaction_count=redacted.redaction_count,
    )


def canonicalize_tool_request(
    entry_type: EntryType,
    target_name: str,
    args: Mapping[str, Any],
    *,
    redactor: RedactionPipeline | None = None,
) -> CanonicalRequest:
    """Build a deterministic, redacted RFC 8785 fingerprint for a tool/search/wiki/code call."""
    if entry_type == EntryType.HTTP:
        raise ValueError("Use canonicalize_http_request for HTTP entry types")
    pipeline = redactor or RedactionPipeline()
    raw_envelope: dict[str, Any] = {
        "entry_type": entry_type.value,
        "target_name": target_name.strip(),
        "args": dict(args),
    }
    redacted = pipeline.redact(raw_envelope)
    canonical_payload = (
        dict(redacted.payload)
        if isinstance(redacted.payload, dict)
        else {"value": redacted.payload}
    )
    return CanonicalRequest(
        entry_type=entry_type,
        canonical_hash=canonical_sha256(canonical_payload),
        canonical_payload=canonical_payload,
        redaction_count=redacted.redaction_count,
    )
