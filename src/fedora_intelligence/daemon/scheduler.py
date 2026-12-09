"""Tiered, cache-aware CollectorScheduler separating capability from observation freshness.

Design properties:
- Each registered collector owns its own collection cadence (e.g., startup-once, 15s, 30s, 300s).
- Caches last successful snapshot and avoids redundant hardware/D-Bus polling between ticks.
- Tracks freshness (`ObservationFreshness`) independently from capability (`CollectorCapability`):
  an `available` sensor can report `stale=True` when its observation exceeds `stale_after_seconds`
  without falsely reporting a capability failure.
- Isolates collector failures: one failing collector never blocks or crashes sibling collectors.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from fedora_intelligence.common.models import CollectorCapability, utc_now
from fedora_intelligence.common.models_m1c import ObservationFreshness
from fedora_intelligence.daemon.collectors.base import BaseCollector

logger = logging.getLogger(__name__)


@dataclass
class ScheduledObservation:
    """Latest cached state returned by CollectorScheduler for one collector."""

    collector: str
    snapshot: Any | None
    capability: CollectorCapability
    freshness: ObservationFreshness


@dataclass
class _Entry:
    collector: BaseCollector[Any]
    interval_seconds: float
    stale_after_seconds: float
    run_once: bool
    last_attempt_mono: float | None = None
    last_success_mono: float | None = None
    last_collected_at: datetime | None = None
    last_success_at: datetime | None = None
    last_duration_ms: float | None = None
    consecutive_failures: int = 0
    last_error: str | None = None
    snapshot: Any | None = None
    capability: CollectorCapability | None = None


class CollectorScheduler:
    """Manages independent tiered collection schedules and freshness metadata."""

    def __init__(
        self,
        *,
        clock_fn: Callable[[], float] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._clock = clock_fn or time.monotonic
        self._now = now_fn or utc_now
        self._entries: dict[str, _Entry] = {}

    def register(
        self,
        collector: BaseCollector[Any],
        *,
        interval_seconds: float,
        stale_after_seconds: float | None = None,
        run_once: bool = False,
    ) -> None:
        """Register a collector with its cadence and staleness threshold."""
        if interval_seconds <= 0:
            raise ValueError(f"interval_seconds must be positive, got {interval_seconds}")
        effective_stale = (
            interval_seconds * 2.5 if stale_after_seconds is None else float(stale_after_seconds)
        )
        if effective_stale <= 0:
            raise ValueError(f"stale_after_seconds must be positive, got {effective_stale}")
        if collector.name in self._entries:
            raise ValueError(f"Collector {collector.name!r} is already registered")
        self._entries[collector.name] = _Entry(
            collector=collector,
            interval_seconds=float(interval_seconds),
            stale_after_seconds=effective_stale,
            run_once=run_once,
        )

    @property
    def registered_names(self) -> list[str]:
        return sorted(self._entries.keys())

    def is_due(self, name: str, *, force: bool = False) -> bool:
        entry = self._require_entry(name)
        if force:
            return True
        if entry.last_attempt_mono is None:
            return True
        if entry.run_once and entry.last_success_mono is not None:
            return False
        return (self._clock() - entry.last_attempt_mono) >= entry.interval_seconds

    def invalidate(self, name: str | None = None) -> None:
        """Mark one or all collectors due for refresh on the next collect_due() call."""
        targets = [self._require_entry(name)] if name is not None else list(self._entries.values())
        for entry in targets:
            entry.last_attempt_mono = None
            if entry.run_once:
                entry.last_success_mono = None

    async def collect_due(self, *, force: bool = False) -> dict[str, ScheduledObservation]:
        """Run only collectors whose interval has elapsed; return current state for all."""
        for name in sorted(self._entries):
            if self.is_due(name, force=force):
                await self._run_entry(self._entries[name])
        return {name: self.get_observation(name) for name in sorted(self._entries)}

    async def collect_one(self, name: str, *, force: bool = False) -> ScheduledObservation:
        entry = self._require_entry(name)
        if self.is_due(name, force=force):
            await self._run_entry(entry)
        return self.get_observation(name)

    def get_observation(self, name: str) -> ScheduledObservation:
        """Return latest cached snapshot, capability, and live-computed freshness."""
        entry = self._require_entry(name)
        now_mono = self._clock()
        age_seconds: float | None = None
        stale = False
        if entry.last_success_mono is not None:
            age_seconds = round(max(0.0, now_mono - entry.last_success_mono), 3)
            if not entry.run_once and age_seconds > entry.stale_after_seconds:
                stale = True
        elif entry.last_attempt_mono is not None:
            stale = True

        freshness = ObservationFreshness(
            collected_at=entry.last_collected_at,
            last_success_at=entry.last_success_at,
            age_seconds=age_seconds,
            stale=stale,
            stale_after_seconds=entry.stale_after_seconds,
            interval_seconds=entry.interval_seconds,
            consecutive_failures=entry.consecutive_failures,
            last_duration_ms=entry.last_duration_ms,
            last_error=entry.last_error,
        )
        capability = entry.capability or CollectorCapability(
            collector=entry.collector.name,
            status="unavailable",
            reason="Collector has not executed yet",
            last_checked_at=self._now(),
        )
        return ScheduledObservation(
            collector=entry.collector.name,
            snapshot=entry.snapshot,
            capability=capability,
            freshness=freshness,
        )

    async def _run_entry(self, entry: _Entry) -> None:
        start_mono = self._clock()
        entry.last_attempt_mono = start_mono
        now = self._now()
        try:
            snap, cap = await entry.collector.collect()
            elapsed_ms = round(max(0.0, (self._clock() - start_mono) * 1000.0), 2)
            entry.last_duration_ms = elapsed_ms
            entry.last_collected_at = now
            entry.capability = cap
            if snap is not None and cap.status != "unavailable":
                entry.snapshot = snap
                entry.last_success_mono = self._clock()
                entry.last_success_at = now
                entry.consecutive_failures = 0
                entry.last_error = None
            else:
                entry.consecutive_failures += 1
                entry.last_error = cap.reason or "Collector returned unavailable"
                # Retain prior snapshot (if any) so freshness can mark it stale cleanly.
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = round(max(0.0, (self._clock() - start_mono) * 1000.0), 2)
            entry.last_duration_ms = elapsed_ms
            entry.last_collected_at = now
            entry.consecutive_failures += 1
            entry.last_error = str(exc)
            logger.exception(
                "Scheduled collector failed",
                extra={"collector": entry.collector.name, "error": str(exc)},
            )
            # Preserve prior capability status if we had one, or mark unavailable if never succeeded.
            if entry.capability is None:
                entry.capability = CollectorCapability(
                    collector=entry.collector.name,
                    status="unavailable",
                    reason=f"Unhandled collector error: {exc}",
                    last_checked_at=now,
                )

    def _require_entry(self, name: str) -> _Entry:
        if name not in self._entries:
            raise KeyError(f"Unknown scheduled collector: {name!r}")
        return self._entries[name]
