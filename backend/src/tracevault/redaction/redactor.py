"""Pre-persistence redaction pipeline scrubbing credentials, tokens, and secrets.

Runs before any prompt, response, HTTP header, or tool payload touches PostgreSQL,
JSONL cassettes, logs, or exported reports.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

_SENSITIVE_KEY_EXACT: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "api_key",
        "apikey",
        "x-api-key",
        "x-auth-token",
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "private_key",
        "client_secret",
        "database_url",
        "database_migration_url",
        "database_readonly_url",
        "connection_string",
        "signing_key",
        "cassette_signing_key",
        "jwt_signing_secret",
        "openai_api_key",
        "anthropic_api_key",
    }
)

_SENSITIVE_KEY_SUFFIXES: tuple[str, ...] = (
    "_api_key",
    "_secret",
    "_password",
    "_token",
    "_private_key",
    "-api-key",
    "-secret",
    "-token",
)

_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "auth_header_credential",
        re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    ),
    (
        "connection_url_credentials",
        re.compile(
            r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|rediss?|mongodb)(?:\+[a-z0-9_]+)?://)"
            r"[^/\s:@]+:[^@\s]+@"
        ),
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    """Redacted payload accompanied by deterministic redaction telemetry."""

    payload: Any
    redaction_count: int
    categories: tuple[str, ...]


class RedactionPipeline:
    """Deterministic recursive redactor for JSON-like trace payloads and strings."""

    def __init__(self, extra_patterns: dict[str, re.Pattern[str]] | None = None) -> None:
        self._patterns: list[tuple[str, re.Pattern[str]]] = list(_VALUE_PATTERNS)
        if extra_patterns:
            for name, pattern in sorted(extra_patterns.items()):
                self._patterns.append((name, pattern))

    @staticmethod
    def _is_sensitive_key(key: str) -> bool:
        normalized = key.strip().lower()
        if normalized in _SENSITIVE_KEY_EXACT:
            return True
        return any(normalized.endswith(suffix) for suffix in _SENSITIVE_KEY_SUFFIXES)

    def _redact_string(self, text: str, categories: set[str]) -> tuple[str, int]:
        count = 0
        result = text
        for category, pattern in self._patterns:
            if category == "connection_url_credentials":
                result, n = pattern.subn(rf"\1{REDACTED_PLACEHOLDER}@", result)
            elif category == "auth_header_credential":
                result, n = pattern.subn(rf"\1 {REDACTED_PLACEHOLDER}", result)
            else:
                result, n = pattern.subn(REDACTED_PLACEHOLDER, result)
            if n > 0:
                count += n
                categories.add(category)
        return result, count

    def _walk(self, value: Any, categories: set[str]) -> tuple[Any, int]:
        if value is None or isinstance(value, (bool, int, float)):
            return value, 0
        if isinstance(value, str):
            return self._redact_string(value, categories)
        if isinstance(value, Mapping):
            total = 0
            cleaned: dict[str, Any] = {}
            for raw_key, item in value.items():
                key = str(raw_key)
                if self._is_sensitive_key(key):
                    cleaned[key] = REDACTED_PLACEHOLDER
                    total += 1
                    categories.add("sensitive_key")
                else:
                    redacted_val, n = self._walk(item, categories)
                    cleaned[key] = redacted_val
                    total += n
            return cleaned, total
        if isinstance(value, list):
            total = 0
            items: list[Any] = []
            for elem in value:
                redacted_elem, n = self._walk(elem, categories)
                items.append(redacted_elem)
                total += n
            return items, total
        if isinstance(value, tuple):
            total = 0
            tuple_items: list[Any] = []
            for elem in value:
                redacted_elem, n = self._walk(elem, categories)
                tuple_items.append(redacted_elem)
                total += n
            return tuple(tuple_items), total
        return self._redact_string(str(value), categories)

    def redact(self, payload: Any) -> RedactionResult:
        """Recursively redact sensitive keys and credential patterns from payload."""
        categories: set[str] = set()
        cleaned, count = self._walk(payload, categories)
        return RedactionResult(
            payload=cleaned,
            redaction_count=count,
            categories=tuple(sorted(categories)),
        )

    def redact_text(self, text: str) -> str:
        """Convenience helper returning only the redacted string."""
        return str(self.redact(text).payload)
