"""Base collector interface enforcing explicit capability & graceful degradation reporting."""

from __future__ import annotations

from abc import ABC, abstractmethod

from fedora_intelligence.common.models import CollectorCapability


class BaseCollector[SnapshotT](ABC):
    """Abstract base class for read-only Fedora Intelligence collectors."""

    name: str

    @abstractmethod
    async def collect(self) -> tuple[SnapshotT | None, CollectorCapability]:
        """Collect a read-only snapshot and report explicit capability status.

        Implementations must never fabricate unavailable data and must catch
        subsystem-specific errors to return a `degraded` or `unavailable`
        CollectorCapability instead of crashing fi-daemon.
        """
