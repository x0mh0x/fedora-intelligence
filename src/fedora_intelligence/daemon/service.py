"""Single canonical Fedora Intelligence read-only domain service.

Both AF_UNIX IPC and Session D-Bus delegate strictly to this service so there is
one authoritative implementation of system telemetry, capability reporting,
deterministic health evaluation, incident lifecycle tracking, persistence queries,
and live event broadcasting.

Contract: STRUCTURALLY READ-ONLY (M1-B / M1-C3). Zero OS mutation methods exist.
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
from fedora_intelligence.common.models_m1c import (
    HardwareSnapshot,
    PowerSnapshot,
    StorageSnapshot,
)
from fedora_intelligence.common.models_m1c2 import (
    NetworkSnapshot,
    SecuritySnapshot,
    ServicesSnapshot,
)
from fedora_intelligence.common.models_m1c3 import (
    ALL_DOMAINS,
    CapabilitiesFreshnessResponse,
    CapabilityFreshnessItem,
    DomainHealthResponse,
    DomainName,
    IncidentDetailResponse,
    IncidentsQuery,
    IncidentsResponse,
    NormalizedObservation,
    ObservationDetailResponse,
    ObservationsQuery,
    ObservationsResponse,
    SystemHealthAssessment,
)
from fedora_intelligence.daemon.collectors import (
    BaseCollector,
    HardwareCollector,
    HostMetricsCollector,
    JournalProbeCollector,
    NetworkCollector,
    PowerCollector,
    SecurityCollector,
    ServicesCollector,
    StorageCollector,
    SystemdProbeCollector,
)
from fedora_intelligence.daemon.intelligence import (
    HealthEngine,
    IncidentEngine,
    compute_observations_digest,
    normalize_hardware,
    normalize_network,
    normalize_power,
    normalize_security,
    normalize_services,
    normalize_storage,
)
from fedora_intelligence.daemon.scheduler import CollectorScheduler
from fedora_intelligence.daemon.storage import StateRepository, StorageError

logger = logging.getLogger(__name__)

# Tiered collection cadences (interval_seconds, stale_after_seconds) tuned for 16 GB ThinkPad
DOMAIN_COLLECTION_TIERS: dict[DomainName, tuple[float, float]] = {
    "hardware": (15.0, 45.0),
    "power": (30.0, 90.0),
    "services": (30.0, 90.0),
    "network": (60.0, 150.0),
    "security": (60.0, 150.0),
    "storage": (300.0, 750.0),
}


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
        hardware_collector: BaseCollector[HardwareSnapshot] | None = None,
        power_collector: BaseCollector[PowerSnapshot] | None = None,
        storage_collector: BaseCollector[StorageSnapshot] | None = None,
        network_collector: BaseCollector[NetworkSnapshot] | None = None,
        security_collector: BaseCollector[SecuritySnapshot] | None = None,
        services_collector: BaseCollector[ServicesSnapshot] | None = None,
        scheduler: CollectorScheduler | None = None,
        health_engine: HealthEngine | None = None,
        incident_engine: IncidentEngine | None = None,
    ) -> None:
        self._config = config
        self._repository = repository
        self._host_collector = host_collector or HostMetricsCollector()
        self._systemd_collector = systemd_collector or SystemdProbeCollector()
        self._journal_collector = journal_collector or JournalProbeCollector(
            journal_scope=config.journal_scope,
            probe_interval_seconds=config.journal_probe_interval_seconds,
        )

        any_domain_injected = any(
            c is not None
            for c in (
                hardware_collector,
                power_collector,
                storage_collector,
                network_collector,
                security_collector,
                services_collector,
            )
        )
        self._domain_collectors_enabled = config.enable_domain_collectors or any_domain_injected
        self._scheduler = scheduler or CollectorScheduler()
        self._health_engine = health_engine or HealthEngine(
            enable_psi_thresholds=config.enable_psi_thresholds
        )
        self._incident_engine = incident_engine or IncidentEngine()
        self._incidents_hydrated = False

        if self._domain_collectors_enabled:
            domain_instances: dict[DomainName, BaseCollector[Any]] = {
                "hardware": hardware_collector or HardwareCollector(),
                "power": power_collector or PowerCollector(),
                "storage": storage_collector or StorageCollector(),
                "network": network_collector or NetworkCollector(),
                "security": security_collector or SecurityCollector(journal_scope=config.journal_scope),
                "services": services_collector or ServicesCollector(),
            }
            for domain, collector in domain_instances.items():
                interval_s, stale_s = DOMAIN_COLLECTION_TIERS[domain]
                if collector.name not in self._scheduler.registered_names:
                    self._scheduler.register(
                        collector,
                        interval_seconds=interval_s,
                        stale_after_seconds=stale_s,
                    )

        self._started_at = utc_now()
        self._started_monotonic = time.monotonic()
        self._dbus_registered = False
        self._initialized = False

        self._host_snapshot: HostMetricsSnapshot | None = None
        self._systemd_snapshot: SystemdProbeSnapshot | None = None
        self._journal_snapshot: JournalProbeSnapshot | None = None
        self._capabilities: dict[str, CollectorCapability] = {}

        self._latest_observations: list[NormalizedObservation] = []
        self._latest_observations_by_id: dict[str, NormalizedObservation] = {}
        self._last_persisted_obs_digest: str | None = None
        self._last_domain_eval_sig: tuple[tuple[str, Any, bool], ...] | None = None
        self._latest_health: SystemHealthAssessment = self._health_engine.evaluate([])

        self._metric_buffer: deque[HostMetricsSnapshot] = deque(maxlen=256)
        self._event_subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._event_seq = 0

    @property
    def config(self) -> DaemonConfig:
        return self._config

    @property
    def repository(self) -> StateRepository:
        return self._repository

    @property
    def scheduler(self) -> CollectorScheduler:
        return self._scheduler

    @property
    def health_engine(self) -> HealthEngine:
        return self._health_engine

    @property
    def incident_engine(self) -> IncidentEngine:
        return self._incident_engine

    def set_dbus_registered(self, registered: bool) -> None:
        self._dbus_registered = registered

    def _hydrate_incidents_once(self) -> None:
        if self._incidents_hydrated:
            return
        try:
            persisted = self._repository.query_incidents(limit=200)
            if persisted:
                self._incident_engine.load_incidents(persisted)
            self._incidents_hydrated = True
        except StorageError:
            # Repository may not be initialized in pure unit-test contexts.
            pass

    async def collect_once(self) -> None:
        """Execute one read-only collection pass across M1-B and (when enabled) M1-C collectors."""
        self._hydrate_incidents_once()

        host_snap, host_cap = await self._safe_collect(self._host_collector)
        sys_snap, sys_cap = await self._safe_collect(self._systemd_collector)
        jrn_snap, jrn_cap = await self._safe_collect(self._journal_collector)

        self._host_snapshot = host_snap
        self._systemd_snapshot = sys_snap
        self._journal_snapshot = jrn_snap
        for cap in (host_cap, sys_cap, jrn_cap):
            self._capabilities[cap.collector] = cap
            self._persist_capability(cap)

        if host_snap is not None:
            self._metric_buffer.append(host_snap)

        if self._domain_collectors_enabled:
            await self._collect_and_evaluate_domains()

        self._initialized = True
        self._publish_event(
            "snapshot.updated",
            {
                "status": self._compute_overall_status(),
                "overall_health": self._latest_health.overall_severity,
                "active_incidents": len(self._incident_engine.active_incidents()),
                "collectors": {k: v.status for k, v in self._capabilities.items()},
                "timestamp": utc_now().isoformat(),
            },
        )

    async def _collect_and_evaluate_domains(self) -> None:
        scheduled = await self._scheduler.collect_due()
        eval_sig = tuple(
            (name, obs_state.freshness.collected_at, obs_state.freshness.stale)
            for name, obs_state in sorted(scheduled.items())
        )
        if eval_sig == self._last_domain_eval_sig:
            # No domain collector executed a new cycle or changed staleness; avoid double-counting hysteresis.
            return
        self._last_domain_eval_sig = eval_sig

        for name, obs_state in scheduled.items():
            self._capabilities[name] = obs_state.capability
            self._persist_capability(obs_state.capability)

        observations: list[NormalizedObservation] = []
        normalizer_map: dict[DomainName, Any] = {
            "hardware": normalize_hardware,
            "power": normalize_power,
            "storage": normalize_storage,
            "network": normalize_network,
            "security": normalize_security,
            "services": normalize_services,
        }
        for domain in ALL_DOMAINS:
            entry = scheduled.get(domain)
            if entry is None:
                continue
            observations.extend(normalizer_map[domain](entry.snapshot, entry.freshness))

        self._latest_observations = observations
        self._latest_observations_by_id = {o.observation_id: o for o in observations}

        # Avoid redundant SQLite observation writes when material values haven't changed.
        digest = compute_observations_digest(observations)
        if observations and digest != self._last_persisted_obs_digest:
            try:
                self._repository.insert_observations_batch(observations)
                self._last_persisted_obs_digest = digest
            except StorageError as exc:
                logger.warning("Failed persisting normalized observations", extra={"error": str(exc)})

        assessment = self._health_engine.evaluate(
            observations,
            active_incident_count=len(self._incident_engine.active_incidents()),
        )
        changed_incidents = self._incident_engine.process_assessment(assessment)
        if changed_incidents:
            try:
                self._repository.upsert_incidents_batch(changed_incidents)
            except StorageError as exc:
                logger.warning("Failed persisting updated incidents", extra={"error": str(exc)})

        self._latest_health = assessment.model_copy(
            update={"active_incident_count": len(self._incident_engine.active_incidents())}
        )

    def _persist_capability(self, cap: CollectorCapability) -> None:
        try:
            self._repository.upsert_capability(cap)
        except StorageError as exc:
            logger.warning(
                "Failed persisting collector capability",
                extra={"collector": cap.collector, "error": str(exc)},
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

    def prune_retention(self) -> dict[str, int]:
        """Enforce configured retention across raw metrics, observations, and resolved incidents."""
        return {
            "metrics_pruned": self._repository.prune_metrics_older_than(self._config.raw_retention_hours),
            "observations_pruned": self._repository.prune_observations_older_than(
                self._config.observation_retention_hours
            ),
            "incidents_pruned": self._repository.prune_resolved_incidents_older_than(
                self._config.resolved_incident_retention_days
            ),
        }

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
    # Canonical Read-Only Query API (M1-B preserved + M1-C3 additive)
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

    # ---- M1-C3 Additive Read-Only Queries ----

    def get_system_health(self) -> SystemHealthAssessment:
        return self._latest_health

    def get_domain_health(self, domain: DomainName) -> DomainHealthResponse:
        return DomainHealthResponse(assessment=self._latest_health.domains[domain])

    def get_observations(self, query: ObservationsQuery) -> ObservationsResponse:
        # Prefer latest in-memory observations for current tick; fall back to SQLite when empty.
        items = list(self._latest_observations)
        if not items:
            try:
                items = self._repository.query_observations(
                    domain=query.domain,
                    feature=query.feature,
                    limit=query.limit,
                )
                return ObservationsResponse(count=len(items), items=items)
            except StorageError:
                return ObservationsResponse(count=0, items=[])

        if query.domain is not None:
            items = [o for o in items if o.domain == query.domain]
        if query.feature is not None:
            items = [o for o in items if o.feature == query.feature]
        bounded = items[: query.limit]
        return ObservationsResponse(count=len(bounded), items=bounded)

    def get_observation_detail(self, observation_id: str) -> ObservationDetailResponse | None:
        obs = self._latest_observations_by_id.get(observation_id)
        if obs is None:
            try:
                obs = self._repository.get_observation_by_id(observation_id)
            except StorageError:
                obs = None
        if obs is None:
            return None
        return ObservationDetailResponse(observation=obs)

    def get_active_incidents(self, query: IncidentsQuery) -> IncidentsResponse:
        self._hydrate_incidents_once()
        items = self._incident_engine.active_incidents()
        if query.domain is not None:
            items = [i for i in items if i.domain == query.domain]
        if query.severity is not None:
            items = [i for i in items if i.severity == query.severity]
        if query.status is not None:
            items = [i for i in items if i.status == query.status]
        bounded = items[: query.limit]
        return IncidentsResponse(count=len(bounded), items=bounded)

    def get_incident_history(self, query: IncidentsQuery) -> IncidentsResponse:
        self._hydrate_incidents_once()
        try:
            items = self._repository.query_incidents(
                domain=query.domain,
                status=query.status,
                severity=query.severity,
                active_only=False,
                limit=query.limit,
            )
            if items:
                return IncidentsResponse(count=len(items), items=items)
        except StorageError:
            pass
        mem_items = self._incident_engine.all_incidents()
        if query.domain is not None:
            mem_items = [i for i in mem_items if i.domain == query.domain]
        if query.status is not None:
            mem_items = [i for i in mem_items if i.status == query.status]
        if query.severity is not None:
            mem_items = [i for i in mem_items if i.severity == query.severity]
        bounded = mem_items[: query.limit]
        return IncidentsResponse(count=len(bounded), items=bounded)

    def get_incident_detail(self, incident_id: str) -> IncidentDetailResponse | None:
        self._hydrate_incidents_once()
        inc = self._incident_engine.get_by_id(incident_id)
        if inc is None:
            try:
                inc = self._repository.get_incident_by_id(incident_id)
            except StorageError:
                inc = None
        if inc is None:
            return None
        return IncidentDetailResponse(incident=inc)

    def get_capabilities_freshness(self) -> CapabilitiesFreshnessResponse:
        items: list[CapabilityFreshnessItem] = []
        scheduled_names = set(self._scheduler.registered_names)
        for name in sorted(self._capabilities):
            fresh = self._scheduler.get_observation(name).freshness if name in scheduled_names else None
            items.append(
                CapabilityFreshnessItem(
                    collector=name,
                    capability=self._capabilities[name],
                    freshness=fresh,
                )
            )
        return CapabilitiesFreshnessResponse(collectors=items)
