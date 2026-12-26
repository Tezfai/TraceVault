"""Unit tests for RFC 8785 (JCS) deterministic JSON canonicalizer."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from uuid import UUID

import pytest
from pydantic import BaseModel

from tracevault.gateway.canonicalizer import canonical_sha256, canonicalize_json


class SampleEnvelope(BaseModel):
    query: str
    limit: int


def test_key_order_and_whitespace_invariance() -> None:
    left = {"b": [1, {"y": True, "x": None}], "a": 42}
    right = {"a": 42, "b": [1, {"x": None, "y": True}]}
    assert canonicalize_json(left) == '{"a":42,"b":[1,{"x":null,"y":true}]}'
    assert canonicalize_json(left) == canonicalize_json(right)
    assert canonical_sha256(left) == canonical_sha256(right)


def test_number_normalization() -> None:
    payload = {"neg_zero": -0.0, "whole_float": 5.0, "dec": Decimal("10.0"), "frac": 0.25}
    assert canonicalize_json(payload) == '{"dec":10,"frac":0.25,"neg_zero":0,"whole_float":5}'


@pytest.mark.parametrize("bad_num", [math.nan, math.inf, -math.inf, Decimal("NaN")])
def test_non_finite_numbers_rejected(bad_num: float | Decimal) -> None:
    with pytest.raises(ValueError, match="forbidden"):
        canonicalize_json({"x": bad_num})


def test_utc_datetime_uuid_bytes_and_pydantic_normalization() -> None:
    tz_plus_2 = timezone(timedelta(hours=2))
    dt_offset = datetime(2026, 1, 1, 2, 0, 0, tzinfo=tz_plus_2)
    dt_utc = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    assert canonicalize_json(dt_offset) == canonicalize_json(dt_utc) == '"2026-01-01T00:00:00Z"'

    uid = UUID("12345678-1234-4567-89ab-123456789abc")
    assert canonicalize_json(uid) == '"12345678-1234-4567-89ab-123456789abc"'
    assert canonicalize_json(b"hi") == '"base64:aGk="'
    assert canonicalize_json(SampleEnvelope(query="test", limit=3)) == '{"limit":3,"query":"test"}'


def test_naive_datetime_rejected() -> None:
    with pytest.raises(ValueError, match="Naive datetime"):
        canonicalize_json(datetime(2026, 1, 1, 0, 0, 0))  # noqa: DTZ001


def test_non_string_dict_key_rejected() -> None:
    with pytest.raises(TypeError, match="must be str"):
        canonicalize_json({1: "one"})
