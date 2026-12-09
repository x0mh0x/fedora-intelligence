"""Unit tests for M1-C1 capability vs. freshness separation and CollectorScheduler."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from fedora_intelligence.common.models import CollectorCapability
from fedora_intelligence.common.models_m1c import (
    FeatureAvailability,
    FeatureCapability,
    ObservationFreshness,
)
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.scheduler import CollectorScheduler


class _FakeClock:
    def __init__(self, start_mono: float = 1000.0) -> None:
        self.mono = start_mono
        self.base_dt = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)

    def advance(self, seconds: float) -> None:
        self.mono += seconds

    def monotonic(self) -> float:
        return self.mono

    def now(self) -> datetime:
        return self.base_dt + timedelta(seconds=self.mono - 1000.0)


class _StubCollector(BaseCollector[dict[str, Any]]):
    def __init__(
        self,
        name: str,
        *,
        fail_with: Exception | None = None,
        return_unavailable: bool = False,
    ) -> None:
        self.name = name
        self.calls = 0
        self.fail_with = fail_with
        self.return_unavailable = return_unavailable

    async def collect(self) -> tuple[dict[str, Any] | None, CollectorCapability]:
        self.calls += 1
        if self.fail_with is not None:
            raise self.fail_with
        if self.return_unavailable:
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="Simulated temporary outage",
            )
        return {"seq": self.calls}, CollectorCapability(
            collector=self.name,
            status="available",
        )


def test_feature_availability_states_exclude_stale() -> None:
    expected_states: list[FeatureAvailability] = [
        "available",
        "unsupported",
        "not_detected",
        "permission_limited",
        "dependency_missing",
        "temporarily_unavailable",
        "disabled_by_policy",
        "unknown",
    ]
    for state in expected_states:
        cap = FeatureCapability(feature="test_feat", availability=state)
        assert cap.availability == state

    # Stale is a freshness dimension, never a feature availability failure.
    with pytest.raises(ValidationError):
        FeatureCapability(feature="test_feat", availability="stale")  # type: ignore[arg-type]


def test_m1b_collector_capability_wire_contract_unchanged() -> None:
    for status in ("available", "degraded", "unavailable"):
        cap = CollectorCapability(collector="host_metrics", status=status)
        dumped = cap.model_dump()
        assert set(dumped.keys()) == {
            "collector",
            "status",
            "reason",
            "available_features",
            "unavailable_features",
            "missing_permissions",
            "last_checked_at",
        }
        assert dumped["status"] == status

    with pytest.raises(ValidationError):
        CollectorCapability(collector="host_metrics", status="not_detected")  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_scheduler_tiered_intervals_and_caching() -> None:
    clock = _FakeClock()
    scheduler = CollectorScheduler(clock_fn=clock.monotonic, now_fn=clock.now)

    fast = _StubCollector("hardware")
    slow = _StubCollector("storage")
    once = _StubCollector("dmi_boot")

    scheduler.register(fast, interval_seconds=15.0, stale_after_seconds=40.0)
    scheduler.register(slow, interval_seconds=300.0, stale_after_seconds=600.0)
    scheduler.register(once, interval_seconds=60.0, run_once=True)

    # First run executes all three.
    obs1 = await scheduler.collect_due()
    assert fast.calls == 1
    assert slow.calls == 1
    assert once.calls == 1
    assert obs1["hardware"].snapshot == {"seq": 1}
    assert obs1["hardware"].freshness.stale is False
    assert obs1["hardware"].freshness.age_seconds == 0.0

    # After 10s, none are due — cached observations returned with zero extra calls.
    clock.advance(10.0)
    obs2 = await scheduler.collect_due()
    assert fast.calls == 1
    assert slow.calls == 1
    assert once.calls == 1
    assert obs2["hardware"].freshness.age_seconds == 10.0
    assert obs2["hardware"].freshness.stale is False

    # After +6s (t=16s), only fast collector refreshes.
    clock.advance(6.0)
    obs3 = await scheduler.collect_due()
    assert fast.calls == 2
    assert slow.calls == 1
    assert once.calls == 1
    assert obs3["hardware"].snapshot == {"seq": 2}
    assert obs3["storage"].snapshot == {"seq": 1}

    # After +300s (t=316s), slow refreshes; run_once still stays at 1.
    clock.advance(300.0)
    await scheduler.collect_due()
    assert slow.calls == 2
    assert once.calls == 1

    # Explicit invalidate forces run_once to re-collect.
    scheduler.invalidate("dmi_boot")
    await scheduler.collect_due()
    assert once.calls == 2


@pytest.mark.asyncio
async def test_stale_observation_is_independent_of_capability() -> None:
    clock = _FakeClock()
    scheduler = CollectorScheduler(clock_fn=clock.monotonic, now_fn=clock.now)

    col = _StubCollector("hardware")
    scheduler.register(col, interval_seconds=15.0, stale_after_seconds=30.0)

    await scheduler.collect_due()
    # Advance past stale threshold without polling again.
    clock.advance(45.0)
    obs = scheduler.get_observation("hardware")

    assert obs.capability.status == "available"
    assert obs.freshness.stale is True
    assert obs.freshness.age_seconds == 45.0
    assert obs.snapshot == {"seq": 1}


@pytest.mark.asyncio
async def test_scheduler_failure_isolation_and_recovery() -> None:
    clock = _FakeClock()
    scheduler = CollectorScheduler(clock_fn=clock.monotonic, now_fn=clock.now)

    good = _StubCollector("power")
    flaky = _StubCollector("storage")
    scheduler.register(good, interval_seconds=15.0, stale_after_seconds=30.0)
    scheduler.register(flaky, interval_seconds=15.0, stale_after_seconds=30.0)

    await scheduler.collect_due()
    assert good.calls == 1
    assert flaky.calls == 1

    # Flaky raises on next cycle; good still collects cleanly.
    flaky.fail_with = RuntimeError("D-Bus socket vanished")
    clock.advance(20.0)
    obs_after_err = await scheduler.collect_due()

    assert obs_after_err["power"].capability.status == "available"
    assert obs_after_err["power"].snapshot == {"seq": 2}
    assert obs_after_err["storage"].snapshot == {"seq": 1}  # Prior snapshot retained
    assert obs_after_err["storage"].freshness.consecutive_failures == 1
    assert obs_after_err["storage"].freshness.last_error == "D-Bus socket vanished"
    assert obs_after_err["storage"].freshness.stale is False

    # Still failing past stale_after_seconds marks observation stale while retaining prior snapshot.
    clock.advance(20.0)
    obs_stale = await scheduler.collect_due()
    assert obs_stale["storage"].freshness.consecutive_failures == 2
    assert obs_stale["storage"].freshness.stale is True
    assert obs_stale["storage"].capability.status == "available"

    # Recovery clears consecutive failures and staleness.
    flaky.fail_with = None
    clock.advance(20.0)
    obs_recovered = await scheduler.collect_due()
    assert obs_recovered["storage"].freshness.consecutive_failures == 0
    assert obs_recovered["storage"].freshness.last_error is None
    assert obs_recovered["storage"].freshness.stale is False
    assert obs_recovered["storage"].snapshot == {"seq": 4}


def test_observation_freshness_model_validation() -> None:
    f = ObservationFreshness(
        stale=True,
        stale_after_seconds=30.0,
        interval_seconds=15.0,
        consecutive_failures=1,
    )
    assert f.stale is True
    with pytest.raises(ValidationError):
        ObservationFreshness(stale_after_seconds=0.0, interval_seconds=15.0)
