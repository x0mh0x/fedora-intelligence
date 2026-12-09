"""Thin Session D-Bus adapter for native Linux integration (io.fedoraintelligence.Daemon1).

Delegates 100% of queries to FedoraIntelligenceService and returns identical
canonical v1 JSON schemas as AF_UNIX IPC — zero duplicate business logic,
strictly read-only.
"""

from __future__ import annotations

import logging
from typing import Any

from pydantic import ValidationError

from fedora_intelligence.common.models import API_VERSION, AUTONOMY_MODE, MetricsHistoryQuery
from fedora_intelligence.common.models_m1c3 import (
    ALL_DOMAINS,
    IncidentsQuery,
    ObservationsQuery,
)
from fedora_intelligence.daemon.service import FedoraIntelligenceService

logger = logging.getLogger(__name__)

DBUS_BUS_NAME = "io.fedoraintelligence.Daemon1"
DBUS_OBJECT_PATH = "/io/fedoraintelligence/Daemon1"
DBUS_INTERFACE_NAME = "io.fedoraintelligence.Daemon1"

DBUS_READ_ONLY_METHODS: frozenset[str] = frozenset(
    {
        "GetStatus",
        "GetOverview",
        "GetCapabilities",
        "GetCapabilitiesFreshness",
        "GetMetricsHistory",
        "GetJournalProbe",
        "GetSystemHealth",
        "GetDomainHealth",
        "GetObservations",
        "GetActiveIncidents",
        "GetIncidentHistory",
    }
)


class DbusServiceAdapter:
    """Manages Session D-Bus export lifecycle with graceful fallback when bus is absent."""

    def __init__(self, service: FedoraIntelligenceService) -> None:
        self._service = service
        self._bus: Any = None
        self._interface: Any = None

    @property
    def connected(self) -> bool:
        return self._bus is not None

    async def start(self) -> bool:
        """Connect to Session D-Bus and export io.fedoraintelligence.Daemon1."""
        if not self._service.config.enable_dbus:
            self._service.set_dbus_registered(False)
            return False
        try:
            from dbus_next.aio.message_bus import MessageBus
            from dbus_next.constants import BusType, PropertyAccess
            from dbus_next.errors import DBusError
            from dbus_next.service import ServiceInterface, dbus_property, method, signal
        except ImportError as exc:
            logger.warning("dbus_next unavailable; skipping Session D-Bus export", extra={"error": str(exc)})
            self._service.set_dbus_registered(False)
            return False

        service_ref = self._service

        class Daemon1Interface(ServiceInterface):  # type: ignore[misc]
            def __init__(self) -> None:
                super().__init__(DBUS_INTERFACE_NAME)

            @dbus_property(access=PropertyAccess.READ)  # type: ignore[untyped-decorator]
            def ApiVersion(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return API_VERSION

            @dbus_property(access=PropertyAccess.READ)  # type: ignore[untyped-decorator]
            def Mode(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return AUTONOMY_MODE

            @dbus_property(access=PropertyAccess.READ)  # type: ignore[untyped-decorator]
            def SchemaVersion(self) -> u:  # type: ignore[name-defined]  # noqa: F821
                return int(service_ref.repository.schema_version)

            @method()  # type: ignore[untyped-decorator]
            def GetStatus(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return service_ref.get_status().model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetOverview(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return service_ref.get_overview().model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetCapabilities(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return service_ref.get_capabilities().model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetMetricsHistory(self, limit: u) -> s:  # type: ignore[name-defined]  # noqa: F821
                try:
                    query = MetricsHistoryQuery(limit=int(limit))
                except ValidationError as exc:
                    raise DBusError(
                        "io.fedoraintelligence.Error.InvalidArgs",
                        f"Invalid limit parameter: {exc}",
                    ) from exc
                return service_ref.get_metrics_history(query).model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetJournalProbe(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return service_ref.get_journal_probe().model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetCapabilitiesFreshness(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return service_ref.get_capabilities_freshness().model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetSystemHealth(self) -> s:  # type: ignore[name-defined]  # noqa: F821
                return service_ref.get_system_health().model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetDomainHealth(self, domain: s) -> s:  # type: ignore[name-defined]  # noqa: F821
                dom_s = str(domain)
                if dom_s not in ALL_DOMAINS:
                    raise DBusError(
                        "io.fedoraintelligence.Error.InvalidArgs",
                        f"Unsupported intelligence domain: {dom_s}",
                    )
                return service_ref.get_domain_health(dom_s).model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetObservations(self, domain: s, limit: u) -> s:  # type: ignore[name-defined]  # noqa: F821
                dom_opt = str(domain).strip() or None
                try:
                    query = ObservationsQuery.model_validate({"domain": dom_opt, "limit": int(limit)})
                except ValidationError as exc:
                    raise DBusError(
                        "io.fedoraintelligence.Error.InvalidArgs",
                        f"Invalid observations query: {exc}",
                    ) from exc
                return service_ref.get_observations(query).model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetActiveIncidents(self, limit: u) -> s:  # type: ignore[name-defined]  # noqa: F821
                try:
                    query = IncidentsQuery(limit=int(limit))
                except ValidationError as exc:
                    raise DBusError(
                        "io.fedoraintelligence.Error.InvalidArgs",
                        f"Invalid incidents limit: {exc}",
                    ) from exc
                return service_ref.get_active_incidents(query).model_dump_json()

            @method()  # type: ignore[untyped-decorator]
            def GetIncidentHistory(self, limit: u) -> s:  # type: ignore[name-defined]  # noqa: F821
                try:
                    query = IncidentsQuery(limit=int(limit))
                except ValidationError as exc:
                    raise DBusError(
                        "io.fedoraintelligence.Error.InvalidArgs",
                        f"Invalid incident history limit: {exc}",
                    ) from exc
                return service_ref.get_incident_history(query).model_dump_json()

            @signal()  # type: ignore[untyped-decorator]
            def SnapshotUpdated(self, payload_json: s) -> s:  # type: ignore[name-defined]  # noqa: F821
                return payload_json

        try:
            bus = await MessageBus(bus_type=BusType.SESSION).connect()
            iface = Daemon1Interface()
            bus.export(DBUS_OBJECT_PATH, iface)
            await bus.request_name(DBUS_BUS_NAME)
            self._bus = bus
            self._interface = iface
            self._service.set_dbus_registered(True)
            logger.info(
                "Session D-Bus interface exported",
                extra={"bus_name": DBUS_BUS_NAME, "object_path": DBUS_OBJECT_PATH},
            )
            return True
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Session D-Bus unavailable; continuing with AF_UNIX IPC only",
                extra={"error": str(exc)},
            )
            self._service.set_dbus_registered(False)
            return False

    def emit_snapshot_updated(self, payload_json: str) -> None:
        if self._interface is not None:
            try:
                self._interface.SnapshotUpdated(payload_json)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Failed emitting D-Bus SnapshotUpdated signal", extra={"error": str(exc)})

    async def stop(self) -> None:
        if self._bus is not None:
            try:
                self._bus.disconnect()
            finally:
                self._bus = None
                self._interface = None
                self._service.set_dbus_registered(False)
            logger.info("Session D-Bus interface disconnected")
