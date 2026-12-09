"""Minimal M1-B read-only systemd top-level availability probe.

Explicitly excludes comprehensive service/unit/process monitoring (deferred to M1-C).
Queries only SystemState, failed unit counts, and hermes-gateway.service user state
over D-Bus (org.freedesktop.systemd1).
"""

from __future__ import annotations

import logging
from typing import Any

from fedora_intelligence.common.models import (
    CollectorCapability,
    SystemdProbeSnapshot,
    utc_now,
)

from .base import BaseCollector

logger = logging.getLogger(__name__)

_SYSTEMD_BUS = "org.freedesktop.systemd1"
_SYSTEMD_PATH = "/org/freedesktop/systemd1"
_SYSTEMD_MGR_IFACE = "org.freedesktop.systemd1.Manager"
_DBUS_PROPS_IFACE = "org.freedesktop.DBus.Properties"


class SystemdProbeCollector(BaseCollector[SystemdProbeSnapshot]):
    """Unprivileged read-only probe of system & user systemd managers via D-Bus."""

    name = "systemd_probe"

    async def collect(self) -> tuple[SystemdProbeSnapshot | None, CollectorCapability]:
        now = utc_now()
        try:
            from dbus_next.aio.message_bus import MessageBus
            from dbus_next.constants import BusType, MessageType
            from dbus_next.message import Message
        except ImportError as exc:
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason=f"dbus_next not installed: {exc}",
                unavailable_features=["system_bus", "user_bus"],
                last_checked_at=now,
            )

        available_features: list[str] = []
        unavailable_features: list[str] = []

        system_bus_reachable = False
        system_state: str | None = None
        failed_system_count: int | None = None

        user_bus_reachable = False
        failed_user_count: int | None = None
        hermes_active: str | None = None
        hermes_sub: str | None = None

        # 1. System bus probe (read-only)
        try:
            sys_bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
            try:
                system_bus_reachable = True
                available_features.append("system_bus")
                state_reply = await sys_bus.call(
                    Message(
                        destination=_SYSTEMD_BUS,
                        path=_SYSTEMD_PATH,
                        interface=_DBUS_PROPS_IFACE,
                        member="Get",
                        signature="ss",
                        body=[_SYSTEMD_MGR_IFACE, "SystemState"],
                    )
                )
                if (
                    state_reply is not None
                    and state_reply.message_type == MessageType.METHOD_RETURN
                    and state_reply.body
                ):
                    val: Any = state_reply.body[0]
                    system_state = str(getattr(val, "value", val))
                    available_features.append("system_state")

                failed_reply = await sys_bus.call(
                    Message(
                        destination=_SYSTEMD_BUS,
                        path=_SYSTEMD_PATH,
                        interface=_DBUS_PROPS_IFACE,
                        member="Get",
                        signature="ss",
                        body=[_SYSTEMD_MGR_IFACE, "NFailedUnits"],
                    )
                )
                if (
                    failed_reply is not None
                    and failed_reply.message_type == MessageType.METHOD_RETURN
                    and failed_reply.body
                ):
                    fval: Any = failed_reply.body[0]
                    failed_system_count = int(getattr(fval, "value", fval))
                    available_features.append("failed_system_units_count")
            finally:
                sys_bus.disconnect()
        except Exception as exc:  # noqa: BLE001
            logger.debug("System bus probe unavailable", extra={"error": str(exc)})
            unavailable_features.append("system_bus")

        # 2. User bus probe (read-only)
        try:
            user_bus = await MessageBus(bus_type=BusType.SESSION).connect()
            try:
                user_bus_reachable = True
                available_features.append("user_bus")

                failed_u_reply = await user_bus.call(
                    Message(
                        destination=_SYSTEMD_BUS,
                        path=_SYSTEMD_PATH,
                        interface=_DBUS_PROPS_IFACE,
                        member="Get",
                        signature="ss",
                        body=[_SYSTEMD_MGR_IFACE, "NFailedUnits"],
                    )
                )
                if (
                    failed_u_reply is not None
                    and failed_u_reply.message_type == MessageType.METHOD_RETURN
                    and failed_u_reply.body
                ):
                    fuval: Any = failed_u_reply.body[0]
                    failed_user_count = int(getattr(fuval, "value", fuval))
                    available_features.append("failed_user_units_count")

                unit_reply = await user_bus.call(
                    Message(
                        destination=_SYSTEMD_BUS,
                        path=_SYSTEMD_PATH,
                        interface=_SYSTEMD_MGR_IFACE,
                        member="ListUnitsByNames",
                        signature="as",
                        body=[["hermes-gateway.service"]],
                    )
                )
                if (
                    unit_reply is not None
                    and unit_reply.message_type == MessageType.METHOD_RETURN
                    and unit_reply.body
                    and unit_reply.body[0]
                ):
                    entry = unit_reply.body[0][0]
                    hermes_active = str(entry[3])
                    hermes_sub = str(entry[4])
                    available_features.append("hermes_gateway_state")
            finally:
                user_bus.disconnect()
        except Exception as exc:  # noqa: BLE001
            logger.debug("User bus probe unavailable", extra={"error": str(exc)})
            unavailable_features.append("user_bus")

        snapshot = SystemdProbeSnapshot(
            collected_at=now,
            system_bus_reachable=system_bus_reachable,
            user_bus_reachable=user_bus_reachable,
            system_state=system_state,
            failed_system_units_count=failed_system_count,
            failed_user_units_count=failed_user_count,
            hermes_gateway_active_state=hermes_active,
            hermes_gateway_sub_state=hermes_sub,
        )

        if not system_bus_reachable and not user_bus_reachable:
            return snapshot, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="Neither system nor user D-Bus systemd1 manager is reachable",
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        if unavailable_features:
            return snapshot, CollectorCapability(
                collector=self.name,
                status="degraded",
                reason=f"Partial systemd D-Bus visibility: missing {', '.join(unavailable_features)}",
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        return snapshot, CollectorCapability(
            collector=self.name,
            status="available",
            available_features=available_features,
            unavailable_features=unavailable_features,
            last_checked_at=now,
        )
