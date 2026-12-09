"""Shared strictly read-only D-Bus client with explicit service/interface/method allowlisting.

Security properties:
- Every call MUST match an entry in `READ_ONLY_DBUS_ALLOWLIST` (bus_type, service,
  object_path prefix, interface, member) BEFORE touching D-Bus.
- Zero mutating methods are permitted (e.g., SetProfile, HoldProfile, SmartUpdate,
  SmartSelftestStart, StartUnit, StopUnit, CreateSnapshot are structurally refused).
- Enforces bounded per-call timeouts and classifies missing services, permission
  errors, and unsupported methods into `FeatureAvailability` states cleanly.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

from fedora_intelligence.common.models_m1c import FeatureAvailability

logger = logging.getLogger(__name__)

DbusBusKind = Literal["system", "session"]

DEFAULT_DBUS_TIMEOUT_SECONDS = 3.0
MAX_DBUS_TIMEOUT_SECONDS = 10.0


@dataclass(frozen=True)
class DbusAllowRule:
    """One permitted read-only D-Bus call target."""

    bus: DbusBusKind
    service: str
    path_prefix: str
    interface: str
    member: str
    exact_path: bool = False


# Explicit read-only allowlist for M1-C1 (UPower, PowerProfiles, UDisks2, Snapper)
# and M1-C2 (NetworkManager, systemd-resolved, FirewallD, systemd1).
READ_ONLY_DBUS_ALLOWLIST: frozenset[DbusAllowRule] = frozenset(
    {
        # UPower (battery & power supply read-only)
        DbusAllowRule(
            "system",
            "org.freedesktop.UPower",
            "/org/freedesktop/UPower",
            "org.freedesktop.UPower",
            "EnumerateDevices",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.UPower",
            "/org/freedesktop/UPower",
            "org.freedesktop.DBus.Properties",
            "Get",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.UPower",
            "/org/freedesktop/UPower",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        # UPower.PowerProfiles / tuned-ppd (strictly Get/GetAll — NEVER Set or HoldProfile)
        DbusAllowRule(
            "system",
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.DBus.Properties",
            "Get",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        # UDisks2 (strictly GetManagedObjects, Properties.GetAll, cached SmartGetAttributes)
        DbusAllowRule(
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2",
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2/drives/",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2/drives/",
            "org.freedesktop.UDisks2.NVMe.Controller",
            "SmartGetAttributes",
        ),
        # Snapper (strictly read-only ListConfigs & ListSnapshots probe)
        DbusAllowRule(
            "system",
            "org.opensuse.Snapper",
            "/org/opensuse/Snapper",
            "org.opensuse.Snapper",
            "ListConfigs",
        ),
        DbusAllowRule(
            "system",
            "org.opensuse.Snapper",
            "/org/opensuse/Snapper",
            "org.opensuse.Snapper",
            "ListSnapshots",
        ),
        # NetworkManager (strictly non-secret Properties.GetAll on exact root, ActiveConnection, Devices)
        DbusAllowRule(
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.DBus.Properties",
            "GetAll",
            exact_path=True,
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/ActiveConnection/",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Devices/",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        # systemd-resolved (strictly read-only Properties.GetAll on Manager)
        DbusAllowRule(
            "system",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        # FirewallD (strictly read-only zone getters — NEVER add/remove/set)
        DbusAllowRule(
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1",
            "getDefaultZone",
        ),
        DbusAllowRule(
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1.zone",
            "getActiveZones",
        ),
        DbusAllowRule(
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1.zone",
            "getZoneSettings2",
        ),
        # systemd1 (system & session managers — strictly read-only Get/GetAll/ListUnits)
        DbusAllowRule(
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.DBus.Properties",
            "Get",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "ListUnits",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "ListUnitsByNames",
        ),
        DbusAllowRule(
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        DbusAllowRule(
            "session",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.DBus.Properties",
            "Get",
        ),
        DbusAllowRule(
            "session",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        DbusAllowRule(
            "session",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "ListUnits",
        ),
        DbusAllowRule(
            "session",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "ListUnitsByNames",
        ),
        DbusAllowRule(
            "session",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
    }
)


class DbusPolicyViolationError(PermissionError):
    """Raised when code attempts a D-Bus call outside the read-only allowlist."""


@dataclass(frozen=True)
class DbusCallResult:
    """Structured outcome of an allowlisted read-only D-Bus call."""

    ok: bool
    value: Any = None
    availability: FeatureAvailability = "available"
    error_name: str | None = None
    error_message: str | None = None


def unwrap_dbus_value(val: Any) -> Any:
    """Recursively unwrap dbus_next Variant objects into plain Python values."""
    if hasattr(val, "value") and hasattr(val, "signature"):
        return unwrap_dbus_value(val.value)
    if isinstance(val, dict):
        return {unwrap_dbus_value(k): unwrap_dbus_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [unwrap_dbus_value(item) for item in val]
    if isinstance(val, tuple):
        return tuple(unwrap_dbus_value(item) for item in val)
    return val


def is_dbus_call_allowed(
    bus: DbusBusKind,
    service: str,
    object_path: str,
    interface: str,
    member: str,
) -> bool:
    """Return True iff the exact call matches READ_ONLY_DBUS_ALLOWLIST."""
    if not object_path.startswith("/") or ".." in object_path:
        return False
    for rule in READ_ONLY_DBUS_ALLOWLIST:
        if (
            rule.bus == bus
            and rule.service == service
            and rule.interface == interface
            and rule.member == member
        ):
            if rule.exact_path:
                if object_path == rule.path_prefix:
                    return True
            elif rule.path_prefix.endswith("/"):
                if object_path.startswith(rule.path_prefix):
                    return True
            elif object_path == rule.path_prefix or object_path.startswith(f"{rule.path_prefix}/"):
                return True
    return False


def classify_dbus_error(
    error_name: str | None,
    error_message: str | None = None,
    *,
    service: str = "",
    member: str = "",
) -> FeatureAvailability:
    """Map D-Bus error names cleanly into FeatureAvailability states."""
    err = (error_name or "").lower()
    msg = (error_message or "").lower()
    if any(
        tok in err
        for tok in (
            "accessdenied",
            "authfailed",
            "permissiondenied",
            "notauthorized",
            "no_permissions",
            "nopermission",
        )
    ):
        return "permission_limited"
    if any(tok in msg for tok in ("permission denied", "not authorized", "access denied", "no_permissions")):
        return "permission_limited"
    # Snapper returns generic org.freedesktop.DBus.Error.Failed on ListSnapshots when ALLOW_USERS=""
    if service == "org.opensuse.Snapper" and member == "ListSnapshots" and "error.failed" in err:
        return "permission_limited"
    if any(tok in err for tok in ("serviceunknown", "namehasnoowner", "spawn.servicenotfound")):
        return "temporarily_unavailable"
    if any(tok in err for tok in ("unknownmethod", "unknowninterface", "unknownproperty", "unknownobject")):
        return "unsupported"
    if "timeout" in err or "noreply" in err:
        return "temporarily_unavailable"
    return "temporarily_unavailable"


TransportCallFn = Callable[
    [DbusBusKind, str, str, str, str, str, list[Any], float],
    Awaitable[DbusCallResult],
]


class ReadOnlyDbusClient:
    """Allowlisted, timeout-bounded, strictly read-only D-Bus caller."""

    def __init__(
        self,
        *,
        timeout_seconds: float = DEFAULT_DBUS_TIMEOUT_SECONDS,
        transport_fn: TransportCallFn | None = None,
    ) -> None:
        if not (0.1 <= timeout_seconds <= MAX_DBUS_TIMEOUT_SECONDS):
            raise ValueError(
                f"timeout_seconds must be within [0.1, {MAX_DBUS_TIMEOUT_SECONDS}], got {timeout_seconds}"
            )
        self._timeout_seconds = float(timeout_seconds)
        self._transport_fn = transport_fn or self._default_transport

    @property
    def timeout_seconds(self) -> float:
        return self._timeout_seconds

    async def call(
        self,
        *,
        bus: DbusBusKind,
        service: str,
        object_path: str,
        interface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
        timeout_seconds: float | None = None,
    ) -> DbusCallResult:
        """Execute an allowlisted read-only D-Bus call with strict policy enforcement."""
        if not is_dbus_call_allowed(bus, service, object_path, interface, member):
            logger.warning(
                "Blocked non-allowlisted D-Bus call",
                extra={
                    "bus": bus,
                    "service": service,
                    "object_path": object_path,
                    "interface": interface,
                    "member": member,
                },
            )
            raise DbusPolicyViolationError(
                f"D-Bus call {bus}:{service} {object_path} {interface}.{member} "
                "is not in READ_ONLY_DBUS_ALLOWLIST"
            )

        effective_timeout = self._timeout_seconds if timeout_seconds is None else timeout_seconds
        if not (0.1 <= effective_timeout <= MAX_DBUS_TIMEOUT_SECONDS):
            raise ValueError(
                f"timeout_seconds must be within [0.1, {MAX_DBUS_TIMEOUT_SECONDS}], got {effective_timeout}"
            )

        try:
            return await asyncio.wait_for(
                self._transport_fn(
                    bus,
                    service,
                    object_path,
                    interface,
                    member,
                    signature,
                    list(body or []),
                    effective_timeout,
                ),
                timeout=effective_timeout,
            )
        except TimeoutError:
            return DbusCallResult(
                ok=False,
                availability="temporarily_unavailable",
                error_name="org.freedesktop.DBus.Error.Timeout",
                error_message=f"D-Bus call timed out after {effective_timeout:.1f}s",
            )
        except Exception as exc:  # noqa: BLE001
            return DbusCallResult(
                ok=False,
                availability="temporarily_unavailable",
                error_name=type(exc).__name__,
                error_message=str(exc),
            )

    @staticmethod
    async def _default_transport(
        bus: DbusBusKind,
        service: str,
        object_path: str,
        interface: str,
        member: str,
        signature: str,
        body: list[Any],
        timeout_seconds: float,
    ) -> DbusCallResult:
        try:
            from dbus_next.aio.message_bus import MessageBus
            from dbus_next.constants import BusType, MessageType
            from dbus_next.message import Message
        except ImportError as exc:
            return DbusCallResult(
                ok=False,
                availability="dependency_missing",
                error_name="ImportError",
                error_message=f"dbus_next not installed: {exc}",
            )

        bus_type = BusType.SYSTEM if bus == "system" else BusType.SESSION
        try:
            conn = await asyncio.wait_for(MessageBus(bus_type=bus_type).connect(), timeout=timeout_seconds)
        except TimeoutError:
            return DbusCallResult(
                ok=False,
                availability="temporarily_unavailable",
                error_name="org.freedesktop.DBus.Error.Timeout",
                error_message=f"Timed out connecting to {bus} D-Bus",
            )
        except Exception as exc:  # noqa: BLE001
            return DbusCallResult(
                ok=False,
                availability="temporarily_unavailable",
                error_name=type(exc).__name__,
                error_message=str(exc),
            )

        try:
            msg = Message(
                destination=service,
                path=object_path,
                interface=interface,
                member=member,
                signature=signature,
                body=body,
            )
            reply = await asyncio.wait_for(conn.call(msg), timeout=timeout_seconds)
            if reply is None:
                return DbusCallResult(
                    ok=False,
                    availability="temporarily_unavailable",
                    error_name="EmptyReply",
                    error_message="D-Bus returned empty reply",
                )
            if reply.message_type == MessageType.ERROR:
                err_name = str(getattr(reply, "error_name", "org.freedesktop.DBus.Error.Failed"))
                err_msg = str(reply.body[0]) if reply.body else err_name
                avail = classify_dbus_error(err_name, err_msg, service=service, member=member)
                return DbusCallResult(
                    ok=False,
                    availability=avail,
                    error_name=err_name,
                    error_message=err_msg,
                )
            raw_body = reply.body
            unwrapped = unwrap_dbus_value(raw_body[0]) if len(raw_body) == 1 else unwrap_dbus_value(raw_body)
            return DbusCallResult(ok=True, value=unwrapped, availability="available")
        finally:
            conn.disconnect()
