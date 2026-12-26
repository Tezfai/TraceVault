"""RFC 8785 (JCS) deterministic JSON canonicalizer and SHA-256 digester.

Guarantees bitwise-identical JSON serialization across runs, dict insertion
orders, and platforms for step request hashing and cassette matching.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from pydantic import BaseModel


def _normalize_number(value: int | float | Decimal) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Non-finite Decimal values are forbidden in canonical JSON")
        float_val = float(value)
    else:
        float_val = value

    if math.isnan(float_val) or math.isinf(float_val):
        raise ValueError("NaN and Infinity are forbidden in canonical JSON (RFC 8785)")
    if float_val == 0.0:
        return "0"
    if float_val.is_integer() and abs(float_val) < 1e21:
        return str(int(float_val))

    # Python's shortest-representation repr matches ES6/JCS for standard finite floats.
    rendered = repr(float_val)
    if "e" in rendered or "E" in rendered:
        mantissa, exponent_str = rendered.lower().split("e", 1)
        exp_val = int(exponent_str)
        if mantissa.endswith(".0"):
            mantissa = mantissa[:-2]
        sign = "+" if exp_val >= 0 else "-"
        return f"{mantissa}e{sign}{abs(exp_val)}"
    return rendered


def _encode_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _canonicalize_value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float, Decimal)):
        return _normalize_number(value)
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, bytes):
        encoded = base64.b64encode(value).decode("ascii")
        return _encode_string(f"base64:{encoded}")
    if isinstance(value, UUID):
        return _encode_string(str(value))
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError("Naive datetime objects are forbidden in canonical JSON; use UTC")
        iso_utc = value.astimezone(UTC).isoformat().replace("+00:00", "Z")
        return _encode_string(iso_utc)
    if isinstance(value, BaseModel):
        return _canonicalize_value(value.model_dump(mode="python"))
    if isinstance(value, Mapping):
        items: list[tuple[str, Any]] = []
        for raw_key, item_val in value.items():
            if not isinstance(raw_key, str):
                raise TypeError(
                    f"Canonical JSON object keys must be str, got {type(raw_key).__name__}"
                )
            items.append((raw_key, item_val))
        # RFC 8785 Section 3.2.3: sort object keys by UTF-16 code units.
        items.sort(key=lambda pair: pair[0].encode("utf-16-be"))
        encoded_pairs = [f"{_encode_string(key)}:{_canonicalize_value(val)}" for key, val in items]
        return "{" + ",".join(encoded_pairs) + "}"
    if isinstance(value, (set, frozenset)):
        rendered_members = sorted(_canonicalize_value(item) for item in value)
        return "[" + ",".join(rendered_members) + "]"
    if isinstance(value, Sequence):
        return "[" + ",".join(_canonicalize_value(item) for item in value) + "]"

    raise TypeError(f"Unsupported type for canonical JSON serialization: {type(value).__name__}")


def canonicalize_json(value: Any) -> str:
    """Serialize any supported Python/Pydantic value to RFC 8785 canonical JSON."""
    return _canonicalize_value(value)


def canonical_sha256(value: Any) -> str:
    """Compute hex SHA-256 digest of the RFC 8785 canonical JSON representation."""
    canonical = canonicalize_json(value)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
