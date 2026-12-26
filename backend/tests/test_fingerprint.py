"""Unit tests for canonical HTTP and tool request fingerprinting."""

from __future__ import annotations

import pytest

from tracevault.gateway.fingerprint import (
    EntryType,
    canonicalize_http_request,
    canonicalize_tool_request,
)
from tracevault.redaction.redactor import REDACTED_PLACEHOLDER


def test_http_fingerprint_ignores_volatile_headers_query_params_and_json_key_order() -> None:
    req_a = canonicalize_http_request(
        "post",
        "https://API.Example.COM:443/v1/search?b=2&a=1&api_key=secret-a&timestamp=111",
        headers={
            "Authorization": "Bearer secret-token-aaa",
            "Date": "Sat, 26 Dec 2026 00:00:00 GMT",
            "X-Request-Id": "req-111",
            "User-Agent": "agent-v1",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body='{"z": 1, "a": {"k2": true, "k1": "v"}}',
    )
    req_b = canonicalize_http_request(
        "POST",
        "https://api.example.com/v1/search?a=1&b=2&api_key=different-secret&nonce=999",
        headers={
            "Authorization": "Bearer completely-different-token",
            "Cookie": "sid=xyz",
            "Traceparent": "00-abc-def-01",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body={"a": {"k1": "v", "k2": True}, "z": 1},
    )

    assert req_a.canonical_hash == req_b.canonical_hash
    assert req_a.canonical_payload == req_b.canonical_payload
    assert req_a.canonical_payload["authority"] == "api.example.com"
    assert req_a.canonical_payload["query"] == [["a", "1"], ["b", "2"]]
    assert req_a.canonical_payload["headers"] == {
        "accept": "application/json",
        "content-type": "application/json",
    }
    assert "secret-a" not in str(req_a.canonical_payload)
    assert "Bearer" not in str(req_a.canonical_payload)


def test_http_fingerprint_changes_on_semantic_argument_change() -> None:
    req_a = canonicalize_http_request("GET", "https://api.example.com/search?q=Ada+Lovelace")
    req_b = canonicalize_http_request("GET", "https://api.example.com/search?q=Alan+Turing")
    assert req_a.canonical_hash != req_b.canonical_hash


def test_tool_fingerprint_redacts_secrets_and_is_key_order_invariant() -> None:
    t1 = canonicalize_tool_request(
        EntryType.TOOL,
        "fetch_doc",
        {"b": 2, "a": 1, "api_key": "secret-1", "note": "sk-proj-abcdefghijklmnopqrstuvwxyz123456"},
    )
    t2 = canonicalize_tool_request(
        EntryType.TOOL,
        "fetch_doc",
        {"a": 1, "b": 2, "api_key": "secret-2", "note": "sk-proj-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"},
    )
    assert t1.canonical_hash == t2.canonical_hash
    assert t1.canonical_payload["args"]["api_key"] == REDACTED_PLACEHOLDER
    assert "sk-proj-" not in t1.canonical_payload["args"]["note"]
    assert t1.redaction_count >= 2


def test_invalid_scheme_rejected() -> None:
    with pytest.raises(ValueError, match="Unsupported"):
        canonicalize_http_request("GET", "file:///etc/passwd")
