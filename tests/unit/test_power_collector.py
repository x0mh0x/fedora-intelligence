"""Unit tests for M1-C1 PowerCollector: ThinkPad thresholds, health, and read-only PowerProfiles."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fedora_intelligence.daemon.collectors.dbus_client import (
    DbusBusKind,
    DbusCallResult,
    ReadOnlyDbusClient,
)
from fedora_intelligence.daemon.collectors.power_collector import (
    PowerCollector,
    normalize_charge_state,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_thinkpad_power_fixture(root: Path) -> tuple[Path, Path]:
    ps = root / "power_supply"
    _write(ps / "AC" / "type", "Mains\n")
    _write(ps / "AC" / "online", "1\n")

    _write(ps / "ucsi-source-psy-USBC000:002" / "type", "USB\n")
    _write(ps / "ucsi-source-psy-USBC000:002" / "online", "1\n")
    _write(ps / "ucsi-source-psy-USBC000:002" / "status", "Charging\n")

    bat = ps / "BAT0"
    _write(bat / "type", "Battery\n")
    _write(bat / "present", "1\n")
    _write(bat / "manufacturer", "LGC\n")
    _write(bat / "model_name", "01AV494\n")
    _write(bat / "technology", "Li-poly\n")
    _write(bat / "status", "Not charging\n")
    _write(bat / "capacity", "78\n")
    _write(bat / "cycle_count", "449\n")
    _write(bat / "energy_now", "26670000\n")
    _write(bat / "energy_full", "34320000\n")
    _write(bat / "energy_full_design", "57000000\n")
    _write(bat / "power_now", "0\n")
    _write(bat / "voltage_now", "12410000\n")
    _write(bat / "charge_control_start_threshold", "75\n")
    _write(bat / "charge_control_end_threshold", "80\n")

    cpu = root / "cpu"
    cpufreq = cpu / "cpu0" / "cpufreq"
    _write(cpufreq / "scaling_driver", "intel_pstate\n")
    _write(cpufreq / "scaling_governor", "powersave\n")
    _write(cpufreq / "energy_performance_preference", "balance_performance\n")
    _write(cpufreq / "scaling_cur_freq", "1100000\n")

    return ps, cpu


@pytest.mark.asyncio
async def test_power_collector_thinkpad_threshold_controlled_and_readonly(tmp_path: Path) -> None:
    ps_root, cpu_root = _build_thinkpad_power_fixture(tmp_path)
    recorded_calls: list[tuple[str, str, str, str]] = []

    async def _fake_transport(
        bus: DbusBusKind,
        service: str,
        object_path: str,
        interface: str,
        member: str,
        _sig: str,
        _body: list[Any],
        _timeout: float,
    ) -> DbusCallResult:
        recorded_calls.append((bus, service, interface, member))
        if service == "org.freedesktop.UPower" and member == "EnumerateDevices":
            return DbusCallResult(ok=True, value=["/org/freedesktop/UPower/devices/battery_BAT0"])
        if service == "org.freedesktop.UPower" and member == "Get":
            return DbusCallResult(ok=True, value=False)
        if service == "org.freedesktop.UPower" and member == "GetAll":
            return DbusCallResult(
                ok=True,
                value={
                    "State": 5,  # pending-charge
                    "Percentage": 78.0,
                    "Capacity": 60.2105,
                    "ChargeCycles": 449,
                    "ChargeStartThreshold": 75,
                    "ChargeEndThreshold": 80,
                },
            )
        if service == "org.freedesktop.UPower.PowerProfiles" and member == "GetAll":
            return DbusCallResult(
                ok=True,
                value={
                    "ActiveProfile": "balanced",
                    "Profiles": [
                        {"Profile": "power-saver", "Driver": "tuned"},
                        {"Profile": "balanced", "Driver": "tuned"},
                        {"Profile": "performance", "Driver": "tuned"},
                    ],
                },
            )
        return DbusCallResult(ok=False, availability="unsupported", error_message="Unexpected call")

    client = ReadOnlyDbusClient(transport_fn=_fake_transport)
    collector = PowerCollector(dbus_client=client, power_supply_root=ps_root, cpu_root=cpu_root)

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"
    assert snap.on_ac_power is True

    assert snap.battery is not None
    assert snap.battery.percentage == 78.0
    assert snap.battery.health_percent == 60.21
    assert snap.battery.cycle_count == 449
    assert snap.battery.charge_start_threshold == 75
    assert snap.battery.charge_end_threshold == 80
    assert snap.battery.raw_status == "Not charging"
    assert snap.battery.upower_state == "pending-charge"
    # Threshold-controlled charging pause is expected behavior, NOT a fault!
    assert snap.battery.charge_state == "threshold_controlled"
    assert snap.battery.threshold_controlled_pause is True

    assert snap.power_profile is not None
    assert snap.power_profile.active_profile == "balanced"
    assert snap.power_profile.available_profiles == ["power-saver", "balanced", "performance"]
    assert snap.power_profile.driver == "tuned"

    assert snap.cpu_power is not None
    assert snap.cpu_power.scaling_governor == "powersave"
    assert snap.features["battery_thresholds"].availability == "available"

    # Verify strictly read-only D-Bus members were invoked.
    members = {m for _, _, _, m in recorded_calls}
    assert members <= {"EnumerateDevices", "Get", "GetAll"}


def test_normalize_charge_state_cases() -> None:
    # Within 75-80% threshold while on AC -> threshold_controlled
    assert normalize_charge_state(
        raw_status="Not charging",
        upower_state="pending-charge",
        on_ac_power=True,
        percentage=78.0,
        charge_start_threshold=75,
        charge_end_threshold=80,
    ) == ("threshold_controlled", True)

    # Not charging with NO thresholds configured -> plain not_charging
    assert normalize_charge_state(
        raw_status="Not charging",
        upower_state=None,
        on_ac_power=True,
        percentage=50.0,
        charge_start_threshold=None,
        charge_end_threshold=None,
    ) == ("not_charging", False)

    # Discharging on battery
    assert normalize_charge_state(
        raw_status="Discharging",
        upower_state="discharging",
        on_ac_power=False,
        percentage=64.0,
        charge_start_threshold=75,
        charge_end_threshold=80,
    ) == ("discharging", False)

    # Charging
    assert normalize_charge_state(
        raw_status="Charging",
        upower_state="charging",
        on_ac_power=True,
        percentage=45.0,
        charge_start_threshold=75,
        charge_end_threshold=80,
    ) == ("charging", False)


@pytest.mark.asyncio
async def test_power_collector_degrades_gracefully_when_dbus_unavailable(tmp_path: Path) -> None:
    ps_root, cpu_root = _build_thinkpad_power_fixture(tmp_path)

    async def _down_transport(*_args: Any) -> DbusCallResult:
        return DbusCallResult(
            ok=False,
            availability="temporarily_unavailable",
            error_name="org.freedesktop.DBus.Error.ServiceUnknown",
            error_message="Service not running",
        )

    client = ReadOnlyDbusClient(transport_fn=_down_transport)
    collector = PowerCollector(dbus_client=client, power_supply_root=ps_root, cpu_root=cpu_root)

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "degraded"
    assert snap.battery is not None
    assert snap.battery.health_percent == 60.21
    assert snap.battery.charge_state == "threshold_controlled"
    assert snap.power_profile is None
    assert snap.features["upower"].availability == "temporarily_unavailable"
    assert snap.features["power_profile"].availability == "temporarily_unavailable"


@pytest.mark.asyncio
async def test_power_collector_desktop_without_battery(tmp_path: Path) -> None:
    ps = tmp_path / "power_supply"
    _write(ps / "AC" / "type", "Mains\n")
    _write(ps / "AC" / "online", "1\n")

    async def _desktop_transport(
        _bus: DbusBusKind,
        service: str,
        _path: str,
        _iface: str,
        member: str,
        _sig: str,
        _body: list[Any],
        _timeout: float,
    ) -> DbusCallResult:
        if service == "org.freedesktop.UPower" and member == "EnumerateDevices":
            return DbusCallResult(ok=True, value=[])
        if service == "org.freedesktop.UPower" and member == "Get":
            return DbusCallResult(ok=True, value=False)
        if service == "org.freedesktop.UPower.PowerProfiles" and member == "GetAll":
            return DbusCallResult(
                ok=True,
                value={"ActiveProfile": "balanced", "Profiles": [{"Profile": "balanced", "Driver": "tuned"}]},
            )
        return DbusCallResult(ok=False, availability="unsupported")

    collector = PowerCollector(
        dbus_client=ReadOnlyDbusClient(transport_fn=_desktop_transport),
        power_supply_root=ps,
        cpu_root=tmp_path / "missing_cpu",
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"
    assert snap.battery is None
    assert snap.features["battery"].availability == "not_detected"
