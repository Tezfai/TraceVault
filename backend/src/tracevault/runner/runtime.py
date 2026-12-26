"""Deterministic runtime virtualizer for clock, PRNG, and UUID generation.

Eliminates host entropy across replay and crash-resume boundaries by exposing
serializable VirtualClock, SeededRandom, and DeterministicUUIDFactory instances.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar
from uuid import UUID

T = TypeVar("T")


class VirtualClock:
    """Monotonic UTC virtual clock with deterministic logical ticks and checkpointing."""

    def __init__(self, start: datetime, *, tick_ms: int = 1) -> None:
        if start.tzinfo is None:
            raise ValueError("VirtualClock start timestamp must be timezone-aware (UTC)")
        if tick_ms < 0:
            raise ValueError("tick_ms must be non-negative")
        self._current: datetime = start.astimezone(UTC)
        self._tick_ms: int = tick_ms

    def peek(self) -> datetime:
        """Return the current virtual UTC time without advancing the clock."""
        return self._current

    def now(self) -> datetime:
        """Return current virtual UTC time and advance by tick_ms."""
        ts = self._current
        if self._tick_ms > 0:
            self._current = self._current + timedelta(milliseconds=self._tick_ms)
        return ts

    def advance_ms(self, delta_ms: int) -> datetime:
        """Advance virtual clock by delta_ms (must be >= 0) and return new timestamp."""
        if delta_ms < 0:
            raise ValueError("VirtualClock cannot move backwards")
        self._current = self._current + timedelta(milliseconds=delta_ms)
        return self._current

    def snapshot(self) -> dict[str, Any]:
        return {
            "current_iso": self._current.isoformat().replace("+00:00", "Z"),
            "tick_ms": self._tick_ms,
        }

    def restore(self, state: dict[str, Any]) -> None:
        iso_str = str(state["current_iso"]).replace("Z", "+00:00")
        self._current = datetime.fromisoformat(iso_str).astimezone(UTC)
        self._tick_ms = int(state["tick_ms"])


class SeededRandom:
    """Isolated deterministic PRNG with JSON-serializable checkpoint state."""

    def __init__(self, seed: int) -> None:
        self._seed = seed
        self._rng = random.Random(seed)  # noqa: S311  # nosec B311

    @property
    def seed(self) -> int:
        return self._seed

    def random(self) -> float:
        return self._rng.random()

    def randint(self, a: int, b: int) -> int:
        return self._rng.randint(a, b)

    def uniform(self, a: float, b: float) -> float:
        return self._rng.uniform(a, b)

    def choice(self, seq: Sequence[T]) -> T:
        return self._rng.choice(seq)

    def snapshot(self) -> dict[str, Any]:
        version, internal_state, gauss_next = self._rng.getstate()
        return {
            "seed": self._seed,
            "version": int(version),
            "internal_state": [int(x) for x in internal_state],
            "gauss_next": gauss_next,
        }

    def restore(self, state: dict[str, Any]) -> None:
        self._seed = int(state["seed"])
        version = int(state["version"])
        internal_state = tuple(int(x) for x in state["internal_state"])
        gauss_next = state["gauss_next"]
        self._rng.setstate((version, internal_state, gauss_next))


class DeterministicUUIDFactory:
    """Generates reproducible RFC 4122 UUIDs derived from (seed, step_index, counter)."""

    def __init__(self, seed: int, *, step_index: int = 0) -> None:
        self._seed = seed
        self._step_index = step_index
        self._counter = 0

    def set_step_index(self, step_index: int) -> None:
        if step_index != self._step_index:
            self._step_index = step_index
            self._counter = 0

    def next_uuid(self) -> UUID:
        material = f"tracevault-uuid-v1:{self._seed}:{self._step_index}:{self._counter}".encode()
        digest = bytearray(hashlib.sha256(material).digest()[:16])
        # Stamp RFC 4122 version 4 and variant 1 bits for valid UUID format.
        digest[6] = (digest[6] & 0x0F) | 0x40
        digest[8] = (digest[8] & 0x3F) | 0x80
        self._counter += 1
        return UUID(bytes=bytes(digest))

    def snapshot(self) -> dict[str, Any]:
        return {
            "seed": self._seed,
            "step_index": self._step_index,
            "counter": self._counter,
        }

    def restore(self, state: dict[str, Any]) -> None:
        self._seed = int(state["seed"])
        self._step_index = int(state["step_index"])
        self._counter = int(state["counter"])


@dataclass
class DeterministicRuntime:
    """Bundled deterministic runtime environment injected into every agent workflow."""

    clock: VirtualClock
    rng: SeededRandom
    uuids: DeterministicUUIDFactory

    @classmethod
    def create(
        cls,
        *,
        seed: int = 42,
        virtual_clock_start: datetime | None = None,
        clock_tick_ms: int = 1,
    ) -> DeterministicRuntime:
        start = virtual_clock_start or datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
        return cls(
            clock=VirtualClock(start, tick_ms=clock_tick_ms),
            rng=SeededRandom(seed),
            uuids=DeterministicUUIDFactory(seed),
        )

    def now(self) -> datetime:
        return self.clock.now()

    def uuid4(self) -> UUID:
        return self.uuids.next_uuid()

    def snapshot(self) -> dict[str, Any]:
        return {
            "clock": self.clock.snapshot(),
            "rng": self.rng.snapshot(),
            "uuids": self.uuids.snapshot(),
        }

    def restore(self, snapshot: dict[str, Any]) -> None:
        self.clock.restore(snapshot["clock"])
        self.rng.restore(snapshot["rng"])
        self.uuids.restore(snapshot["uuids"])
