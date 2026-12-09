"""Single canonical Fedora Intelligence read-only domain service.

Both AF_UNIX IPC and Session D-Bus delegate strictly to this service so there is
one authoritative implementation of system telemetry, capability reporting,
persistence queries, and live event broadcasting.

Contract: STRUCTURALLY READ-ONLY (M1-B). Zero OS mutation methods exist.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time
from collections import deque
from typing import Any

from fedora_intelligence import __version__
from fedora_intelligence.common.config import DaemonConfig
from fedora_intelligence.common.models import (
    CapabilitiesResponse,
    CollectorCapability,
    CollectorStatus,
    DaemonStatusResponse,
    HostMetricsSnapshot,
    JournalProbeResponse,
    JournalProbeSnapshot,
    MetricsHistoryQuery,
    MetricsHistoryResponse,
    OverviewResponse,
    SystemdProbeSnapshot,
    utc_now,
)
from fedora_intelligence.daemon.collectors import (
    BaseCollector,
    HostMetricsCollector,
    JournalProbeCollector,
    SystemdProbeCollector,
)
from fedora_intelligence.daemon.storage import StateRepository, StorageError

logger = logging.getLogger(__name__)


class FedoraIntelligenceService:
    """Canonical read-only service layer for fi-daemon."""

    def __init__(
        self,
        config: DaemonConfig,
        repository: StateRepository,
        *,
        host_collector: BaseCollector[HostMetricsSnapshot] | None = None,
        systemd_collector: BaseCollector[SystemdProbeSnapshot] | None = None,
        journal_collector: BaseCollector[JournalProbeSnapshot] | None = None,
    ) -> None:
        self._config = config
        self._repository = repository
        self._host_collector = host_collector or HostMetricsCollector()
        self._systemd_collector = systemd_collector or SystemdProbeCollector()
        self._journal_collector = journal_collector or JournalProbeCollector(
            journal_scope=config.journal_scope,
            probe_interval_seconds=config.journal_probe_interval_seconds,
        )

        self._started_at = utc_now()
        self._started_monotonic = time.monotonic()
        self._dbus_registered = False
        self._initialized = False

        self._host_snapshot: HostMetricsSnapshot | None = None
        self._systemd_snapshot: SystemdProbeSnapshot | None = None
        self._journal_snapshot: JournalProbeSnapshot | None = None
        self._capabilities: dict[str, CollectorCapability] = {}

        self._metric_buffer: deque[HostMetricsSnapshot] = deque(maxlen=256)
        self._event_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._event_seq = 0

    @property
    def config(self) -> DaemonConfig:
        return self._config

    @property
    def repository(self) -> StateRepository:
        return self._repository

    def set_dbus_registered(self, registered: bool) -> None:
        self._dbus_registered = registered

    async def collect_once(self) -> None:
        """Execute one read-only collection pass across all M1-B collectors."""
        host_snap, host_cap = await self._safe_collect(self._host_collector)
        sys_snap, sys_cap = await self._safe_collect(self._systemd_collector)
        jrn_snap, jrn_cap = await self._safe_collect(self._journal_collector)

        self._host_snapshot = host_snap
        self._systemd_snapshot = sys_snap
        self._journal_snapshot = jrn_snap
        for cap in (host_cap, sys_cap, jrn_cap):
            self._capabilities[cap.collector] = cap
            try:
                self._repository.upsert_capability(cap)
            except StorageError as exc:
                logger.warning(
                    "Failed persisting collector capability",
                    extra={"collector": cap.collector, "error": str(exc)},
                )

        if host_snap is not None:
            self._metric_buffer.append(host_snap)

        self._initialized = True
        self._publish_event(
            "snapshot.updated",
            {
                "status": self._compute_overall_status(),
                "collectors": {k: v.status for k, v in self._capabilities.items()},
                "timestamp": utc_now().isoformat(),
            },
        )

    async def _safe_collect(self, collector: BaseCollector[Any]) -> tuple[Any | None, CollectorCapability]:
        try:
            return await collector.collect()
        except Exception as exc:  # noqa: BLE001
            logger.exception(
                "Unhandled exception in collector",
                extra={"collector": collector.name},
            )
            return None, CollectorCapability(
                collector=collector.name,
                status="unavailable",
                reason=f"Unhandled collector error: {exc}",
                last_checked_at=utc_now(),
            )

    def flush_metrics(self) -> int:
        """Flush buffered raw host metrics to SQLite in one atomic batch transaction."""
        if not self._metric_buffer:
            return 0
        batch = list(self._metric_buffer)
        inserted = self._repository.insert_metrics_batch(batch)
        self._metric_buffer.clear()
        return inserted

    def prune_old_metrics(self) -> int:
        """Enforce raw metric retention window in SQLite."""
        return self._repository.prune_metrics_older_than(self._config.raw_retention_hours)

    def subscribe_events(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)
        self._event_subscribers.add(queue)
        return queue

    def unsubscribe_events(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._event_subscribers.discard(queue)

    def _publish_event(self, event_type: str, payload: dict[str, Any]) -> None:
        self._event_seq += 1
        frame = {
            "api_version": "v1",
            "mode": "read_only",
            "type": event_type,
            "seq": self._event_seq,
            "payload": payload,
        }
        for queue in list(self._event_subscribers):
            if queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(frame)

    def _compute_overall_status(self) -> str:
        if not self._initialized:
            return "starting"
        statuses = [cap.status for cap in self._capabilities.values()]
        if not statuses or any(s != "available" for s in statuses):
            return "degraded"
        return "healthy"

    # ------------------------------------------------------------------
    # Canonical Read-Only Query API (shared by AF_UNIX & Session D-Bus)
    # ------------------------------------------------------------------

    def get_status(self) -> DaemonStatusResponse:
        collectors_summary: dict[str, CollectorStatus] = {
            name: cap.status for name, cap in sorted(self._capabilities.items())
        }
        status_val = self._compute_overall_status()
        return DaemonStatusResponse(
            daemon_version=__version__,
            status="healthy"
            if status_val == "healthy"
            else ("starting" if status_val == "starting" else "degraded"),
            pid=os.getpid(),
            uid=os.geteuid(),
            started_at=self._started_at,
            uptime_seconds=round(max(0.0, time.monotonic() - self._started_monotonic), 2),
            db_schema_version=self._repository.schema_version,
            db_wal_mode=self._repository.wal_enabled,
            dbus_registered=self._dbus_registered,
            socket_path=str(self._config.socket_path),
            buffered_metrics_count=len(self._metric_buffer),
            collectors_summary=collectors_summary,
        )

    def get_capabilities(self) -> CapabilitiesResponse:
        ordered = [self._capabilities[k] for k in sorted(self._capabilities)]
        return CapabilitiesResponse(collectors=ordered)

    def get_overview(self) -> OverviewResponse:
        return OverviewResponse(
            daemon=self.get_status(),
            host_metrics=self._host_snapshot,
            systemd_probe=self._systemd_snapshot,
            journal_probe=self._journal_snapshot,
            capabilities=[self._capabilities[k] for k in sorted(self._capabilities)],
        )

    def get_metrics_history(self, query: MetricsHistoryQuery) -> MetricsHistoryResponse:
        items = self._repository.query_metrics_history(
            limit=query.limit,
            since_minutes=query.since_minutes,
        )
        return MetricsHistoryResponse(count=len(items), items=items)

    def get_journal_probe(self) -> JournalProbeResponse:
        cap = self._capabilities.get(
            "journal_probe",
            CollectorCapability(
                collector="journal_probe",
                status="unavailable",
                reason="Journal probe has not executed yet",
                last_checked_at=utc_now(),
            ),
        )
        return JournalProbeResponse(probe=self._journal_snapshot, capability=cap)
