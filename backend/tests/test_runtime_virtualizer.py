"""Unit tests for DeterministicRuntime (VirtualClock, SeededRandom, UUID factory)."""

from __future__ import annotations

from datetime import UTC, datetime

from tracevault.runner.runtime import DeterministicRuntime


def test_identical_seeds_produce_identical_timestamps_randoms_and_uuids() -> None:
    start = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    rt_a = DeterministicRuntime.create(seed=1337, virtual_clock_start=start)
    rt_b = DeterministicRuntime.create(seed=1337, virtual_clock_start=start)

    seq_a = [(rt_a.now(), rt_a.rng.randint(0, 10000), rt_a.uuid4()) for _ in range(10)]
    seq_b = [(rt_b.now(), rt_b.rng.randint(0, 10000), rt_b.uuid4()) for _ in range(10)]
    assert seq_a == seq_b
    assert len({item[2] for item in seq_a}) == 10


def test_snapshot_and_restore_preserves_exact_future_trajectory() -> None:
    start = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    rt_original = DeterministicRuntime.create(seed=99, virtual_clock_start=start)

    # Consume initial entropy before checkpoint.
    for step_idx in range(3):
        rt_original.uuids.set_step_index(step_idx)
        _ = (rt_original.now(), rt_original.rng.random(), rt_original.uuid4())

    snap = rt_original.snapshot()

    # Continue original trajectory after checkpoint.
    rt_original.uuids.set_step_index(3)
    expected_after = [
        (rt_original.now(), rt_original.rng.randint(1, 999999), rt_original.uuid4())
        for _ in range(5)
    ]

    # Create a completely different runtime, restore checkpoint snapshot, and compare.
    rt_resumed = DeterministicRuntime.create(
        seed=1, virtual_clock_start=datetime(2020, 1, 1, tzinfo=UTC)
    )
    rt_resumed.restore(snap)
    rt_resumed.uuids.set_step_index(3)
    actual_after = [
        (rt_resumed.now(), rt_resumed.rng.randint(1, 999999), rt_resumed.uuid4()) for _ in range(5)
    ]

    assert actual_after == expected_after
