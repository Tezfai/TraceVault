"""Unit tests for mandatory pre-persistence RedactionPipeline."""

from __future__ import annotations

from tracevault.redaction.redactor import REDACTED_PLACEHOLDER, RedactionPipeline


def test_redacts_sensitive_keys_recursively() -> None:
    pipeline = RedactionPipeline()
    payload = {
        "headers": {
            "Authorization": "Bearer secret-header-token-value",
            "X-API-Key": "custom-key-value",
            "Accept": "application/json",
            "Cookie": "sessionid=abc123",
        },
        "nested": {"db_password": "p@ssword123", "safe_query": "Ada Lovelace"},
    }
    res = pipeline.redact(payload)
    assert res.payload["headers"]["Authorization"] == REDACTED_PLACEHOLDER
    assert res.payload["headers"]["X-API-Key"] == REDACTED_PLACEHOLDER
    assert res.payload["headers"]["Cookie"] == REDACTED_PLACEHOLDER
    assert res.payload["headers"]["Accept"] == "application/json"
    assert res.payload["nested"]["db_password"] == REDACTED_PLACEHOLDER
    assert res.payload["nested"]["safe_query"] == "Ada Lovelace"
    assert res.redaction_count == 4
    assert "sensitive_key" in res.categories


def test_redacts_embedded_provider_keys_jwts_and_db_urls_in_free_text() -> None:
    pipeline = RedactionPipeline()
    fake_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    text = (
        "openai=sk-proj-abcdefghijklmnopqrstuvwxyz123456 "
        "anthropic=sk-ant-abcdefghijklmnopqrstuvwxyz123456 "
        "github=ghp_1234567890abcdefghijklmnop "
        "aws=AKIAIOSFODNN7EXAMPLE "
        f"jwt={fake_jwt} "
        "db=postgresql+asyncpg://admin:topsecret@127.0.0.1:5432/tracevault"
    )
    res = pipeline.redact({"prompt": text})
    cleaned = res.payload["prompt"]
    for leaked in (
        "sk-proj-",
        "sk-ant-",
        "ghp_",
        "AKIAIOSFODNN7EXAMPLE",
        "eyJhbGci",
        "topsecret",
    ):
        assert leaked not in cleaned
    assert "postgresql+asyncpg://[REDACTED]@127.0.0.1:5432/tracevault" in cleaned
    assert res.redaction_count >= 6


def test_redacts_pem_private_key_blocks() -> None:
    pipeline = RedactionPipeline()
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----"
    res = pipeline.redact({"note": f"prefix {pem} suffix"})
    assert "BEGIN RSA PRIVATE KEY" not in res.payload["note"]
    assert res.payload["note"] == f"prefix {REDACTED_PLACEHOLDER} suffix"
    assert "pem_private_key" in res.categories
