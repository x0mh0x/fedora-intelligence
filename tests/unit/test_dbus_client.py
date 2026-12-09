"""Unit tests for ReadOnlyDbusClient allowlisting, timeout handling, and error classification."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

import pytest

from fedora_intelligence.daemon.collectors.dbus_client import (
    DbusBusKind,
    DbusCallResult,
    DbusPolicyViolationError,
    ReadOnlyDbusClient,
    classify_dbus_error,
    is_dbus_call_allowed,
    unwrap_dbus_value,
)


@dataclass
class _FakeVariant:
    signature: str
    value: Any


def test_approved_readonly_calls_are_allowlisted() -> None:
    approved = [
        (
            "system",
            "org.freedesktop.UPower",
            "/org/freedesktop/UPower",
            "org.freedesktop.UPower",
            "EnumerateDevices",
        ),
        (
            "system",
            "org.freedesktop.UPower",
            "/org/freedesktop/UPower/devices/battery_BAT0",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        (
            "system",
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        (
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2",
            "org.freedesktop.DBus.ObjectManager",
            "GetManagedObjects",
        ),
        (
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2/drives/Samsung_SSD_990_PRO_1TB_S123",
            "org.freedesktop.UDisks2.NVMe.Controller",
            "SmartGetAttributes",
        ),
        (
            "system",
            "org.opensuse.Snapper",
            "/org/opensuse/Snapper",
            "org.opensuse.Snapper",
            "ListConfigs",
        ),
        (
            "system",
            "org.opensuse.Snapper",
            "/org/opensuse/Snapper",
            "org.opensuse.Snapper",
            "ListSnapshots",
        ),
        # M1-C2: NetworkManager, systemd-resolved, FirewallD, systemd1
        (
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        (
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/ActiveConnection/1",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        (
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Devices/4",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        (
            "system",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        (
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1",
            "getDefaultZone",
        ),
        (
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1.zone",
            "getActiveZones",
        ),
        (
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1.zone",
            "getZoneSettings2",
        ),
        (
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "ListUnits",
        ),
        (
            "session",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/hermes_2dgateway_2eservice",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
    ]
    for bus, service, path, iface, member in approved:
        assert is_dbus_call_allowed(bus, service, path, iface, member) is True  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("bus", "service", "path", "iface", "member"),
    [
        # PowerProfiles mutators MUST be blocked
        (
            "system",
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.DBus.Properties",
            "Set",
        ),
        (
            "system",
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.UPower.PowerProfiles",
            "HoldProfile",
        ),
        (
            "system",
            "org.freedesktop.UPower.PowerProfiles",
            "/org/freedesktop/UPower/PowerProfiles",
            "org.freedesktop.UPower.PowerProfiles",
            "SetProfile",
        ),
        # UDisks2 NVMe SMART mutators MUST be blocked
        (
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2/drives/nvme0",
            "org.freedesktop.UDisks2.NVMe.Controller",
            "SmartUpdate",
        ),
        (
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2/drives/nvme0",
            "org.freedesktop.UDisks2.NVMe.Controller",
            "SmartSelftestStart",
        ),
        (
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2/drives/nvme0",
            "org.freedesktop.UDisks2.NVMe.Controller",
            "SmartSelftestAbort",
        ),
        # Snapper mutators MUST be blocked
        (
            "system",
            "org.opensuse.Snapper",
            "/org/opensuse/Snapper",
            "org.opensuse.Snapper",
            "CreateSingleSnapshot",
        ),
        (
            "system",
            "org.opensuse.Snapper",
            "/org/opensuse/Snapper",
            "org.opensuse.Snapper",
            "DeleteSnapshots",
        ),
        # systemd unit mutators MUST be blocked
        (
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartUnit",
        ),
        (
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "RestartUnit",
        ),
        (
            "session",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StopUnit",
        ),
        (
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "EnableUnitFiles",
        ),
        (
            "system",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "SetUnitProperties",
        ),
        # NetworkManager secrets & mutators MUST be blocked (exact_path prevents /Settings/*)
        (
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Settings/1",
            "org.freedesktop.DBus.Properties",
            "GetAll",
        ),
        (
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Settings/1",
            "org.freedesktop.NetworkManager.Settings.Connection",
            "GetSecrets",
        ),
        (
            "system",
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
            "AddAndActivateConnection",
        ),
        # FirewallD mutators MUST be blocked
        (
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1.zone",
            "addPort",
        ),
        (
            "system",
            "org.fedoraproject.FirewallD1",
            "/org/fedoraproject/FirewallD1",
            "org.fedoraproject.FirewallD1",
            "setDefaultZone",
        ),
        # Path traversal and wrong bus MUST be blocked
        (
            "system",
            "org.freedesktop.UDisks2",
            "/org/freedesktop/UDisks2/drives/../block_devices/nvme0",
            "org.freedesktop.UDisks2.NVMe.Controller",
            "SmartGetAttributes",
        ),
        (
            "session",
            "org.freedesktop.UPower",
            "/org/freedesktop/UPower",
            "org.freedesktop.UPower",
            "EnumerateDevices",
        ),
    ],
)
async def test_prohibited_dbus_calls_raise_policy_violation(
    bus: DbusBusKind,
    service: str,
    path: str,
    iface: str,
    member: str,
) -> None:
    called = False

    async def _should_never_run(*_args: Any) -> DbusCallResult:
        nonlocal called
        called = True
        return DbusCallResult(ok=True)

    client = ReadOnlyDbusClient(transport_fn=_should_never_run)
    with pytest.raises(DbusPolicyViolationError):
        await client.call(
            bus=bus,
            service=service,
            object_path=path,
            interface=iface,
            member=member,
        )
    assert called is False


@pytest.mark.asyncio
async def test_dbus_client_enforces_timeout() -> None:
    async def _slow_transport(*_args: Any) -> DbusCallResult:
        await asyncio.sleep(1.0)
        return DbusCallResult(ok=True, value={})

    client = ReadOnlyDbusClient(timeout_seconds=0.1, transport_fn=_slow_transport)
    result = await client.call(
        bus="system",
        service="org.freedesktop.UPower",
        object_path="/org/freedesktop/UPower",
        interface="org.freedesktop.UPower",
        member="EnumerateDevices",
    )
    assert result.ok is False
    assert result.availability == "temporarily_unavailable"
    assert result.error_name == "org.freedesktop.DBus.Error.Timeout"


def test_classify_dbus_errors() -> None:
    assert classify_dbus_error("org.freedesktop.DBus.Error.AccessDenied") == "permission_limited"
    assert (
        classify_dbus_error(
            "error.no_permissions",
            "org.freedesktop.DBus.Error.Failed",
            service="org.opensuse.Snapper",
            member="ListSnapshots",
        )
        == "permission_limited"
    )
    assert (
        classify_dbus_error(
            "org.freedesktop.DBus.Error.Failed",
            "error.no_permissions",
            service="org.opensuse.Snapper",
            member="ListSnapshots",
        )
        == "permission_limited"
    )
    assert classify_dbus_error("org.freedesktop.DBus.Error.ServiceUnknown") == "temporarily_unavailable"
    assert classify_dbus_error("org.freedesktop.DBus.Error.UnknownMethod") == "unsupported"
    assert classify_dbus_error("org.freedesktop.DBus.Error.NoReply") == "temporarily_unavailable"


def test_unwrap_dbus_value_recursively() -> None:
    nested = {
        "ActiveProfile": _FakeVariant("s", "balanced"),
        "Profiles": _FakeVariant(
            "aa{sv}",
            [{"Profile": _FakeVariant("s", "balanced"), "Driver": _FakeVariant("s", "tuned")}],
        ),
    }
    assert unwrap_dbus_value(nested) == {
        "ActiveProfile": "balanced",
        "Profiles": [{"Profile": "balanced", "Driver": "tuned"}],
    }


def test_invalid_timeout_rejected() -> None:
    with pytest.raises(ValueError, match="timeout_seconds"):
        ReadOnlyDbusClient(timeout_seconds=0.01)
    with pytest.raises(ValueError, match="timeout_seconds"):
        ReadOnlyDbusClient(timeout_seconds=30.0)
