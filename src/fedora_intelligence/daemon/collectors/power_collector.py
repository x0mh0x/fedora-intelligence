"""Read-only M1-C1 PowerCollector: AC/USB-C, Battery health & thresholds, UPower, PowerProfiles.

Security & domain guarantees:
- Strictly read-only: NEVER invokes SetProfile, HoldProfile, ReleaseProfile, or writes to
  battery charge threshold sysfs attributes.
- Understands ThinkPad battery charging thresholds (e.g. 75-80%): a battery at 78% reporting
  raw status `Not charging` (or UPower `pending-charge`) while on AC power is normalized to
  `charge_state = "threshold_controlled"` with `threshold_controlled_pause = True`, NOT a fault.
- Gracefully degrades when UPower, PowerProfiles, or a battery is absent.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fedora_intelligence.common.models import CollectorCapability, utc_now
from fedora_intelligence.common.models_m1c import (
    BatterySnapshot,
    CpuPowerInfo,
    FeatureCapability,
    NormalizedChargeState,
    PowerProfileSnapshot,
    PowerSnapshot,
    PowerSupplyEndpoint,
    summarize_feature_capabilities,
)
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.collectors.dbus_client import ReadOnlyDbusClient

_UPOWER_STATE_MAP: dict[int, str] = {
    0: "unknown",
    1: "charging",
    2: "discharging",
    3: "empty",
    4: "fully-charged",
    5: "pending-charge",
    6: "pending-discharge",
}


def _read_text(path: Path) -> str | None:
    try:
        val = path.read_text(encoding="utf-8", errors="replace").strip()
        return val if val else None
    except OSError:
        return None


def _parse_int(raw: str | None) -> int | None:
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _parse_micro_to_unit(raw: str | None) -> float | None:
    val = _parse_int(raw)
    if val is None or val < 0:
        return None
    return round(val / 1_000_000.0, 4)


def _khz_to_mhz(raw: str | None) -> float | None:
    val = _parse_int(raw)
    if val is None or val < 0:
        return None
    return round(val / 1000.0, 2)


def _as_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    return None


def _as_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    return None


def normalize_charge_state(
    *,
    raw_status: str | None,
    upower_state: str | None,
    on_ac_power: bool | None,
    percentage: float | None,
    charge_start_threshold: int | None,
    charge_end_threshold: int | None,
) -> tuple[NormalizedChargeState, bool]:
    """Normalize battery charging state, explicitly recognizing threshold-controlled pauses."""
    raw_lower = (raw_status or "").strip().lower()
    up_lower = (upower_state or "").strip().lower()

    if raw_lower == "not charging" or up_lower == "pending-charge":
        has_thresholds = charge_start_threshold is not None or charge_end_threshold is not None
        if on_ac_power is True and has_thresholds:
            start = charge_start_threshold if charge_start_threshold is not None else 0
            end = charge_end_threshold if charge_end_threshold is not None else 100
            if percentage is None or (start - 2.0 <= percentage <= end + 2.0) or percentage >= start:
                return "threshold_controlled", True
        return "not_charging", False

    if raw_lower == "charging" or up_lower == "charging":
        return "charging", False
    if raw_lower == "discharging" or up_lower == "discharging":
        return "discharging", False
    if raw_lower == "full" or up_lower == "fully-charged":
        return "full", False
    return "unknown", False


class PowerCollector(BaseCollector[PowerSnapshot]):
    """Read-only power supply, battery health/thresholds, and PowerProfiles collector."""

    name = "power"

    def __init__(
        self,
        *,
        dbus_client: ReadOnlyDbusClient | None = None,
        power_supply_root: Path = Path("/sys/class/power_supply"),
        cpu_root: Path = Path("/sys/devices/system/cpu"),
    ) -> None:
        self._dbus = dbus_client or ReadOnlyDbusClient()
        self._power_supply_root = power_supply_root
        self._cpu_root = cpu_root

    async def collect(self) -> tuple[PowerSnapshot | None, CollectorCapability]:
        now = utc_now()
        features: dict[str, FeatureCapability] = {}

        supplies, on_ac_sysfs, sysfs_battery = self._collect_sysfs_power_supplies()
        upower_props, upower_on_battery, upower_feat = await self._collect_upower()
        features["upower"] = upower_feat

        on_ac_power = on_ac_sysfs
        if on_ac_power is None and upower_on_battery is not None:
            on_ac_power = not upower_on_battery

        features["ac_power"] = FeatureCapability(
            feature="ac_power",
            availability="available" if on_ac_power is not None else "not_detected",
            reason=None if on_ac_power is not None else "No AC/mains power supply state detected",
            source=str(self._power_supply_root),
        )

        battery, bat_feat, thresh_feat = self._build_battery_snapshot(
            sysfs_battery, upower_props, on_ac_power
        )
        features["battery"] = bat_feat
        features["battery_thresholds"] = thresh_feat

        power_profile, profile_feat = await self._collect_power_profile()
        features["power_profile"] = profile_feat

        cpu_power, cpu_power_feat = self._collect_cpu_power()
        features["cpu_power"] = cpu_power_feat

        any_signal = any(v is not None for v in (on_ac_power, battery, power_profile, cpu_power))
        if not any_signal:
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="No power, battery, power-profile, or CPU power telemetry available",
                last_checked_at=now,
            )

        snapshot = PowerSnapshot(
            collected_at=now,
            on_ac_power=on_ac_power,
            power_supplies=supplies,
            battery=battery,
            power_profile=power_profile,
            cpu_power=cpu_power,
            features=features,
        )

        degraded_reasons: list[str] = []
        if upower_feat.availability not in ("available", "not_detected"):
            degraded_reasons.append(f"upower:{upower_feat.availability}")
        if profile_feat.availability not in ("available", "not_detected", "unsupported"):
            degraded_reasons.append(f"power_profile:{profile_feat.availability}")

        avail_feats, unavail_feats, missing_perms = summarize_feature_capabilities(features)
        return snapshot, CollectorCapability(
            collector=self.name,
            status="degraded" if degraded_reasons else "available",
            reason=(
                f"Optional power D-Bus sources degraded ({', '.join(degraded_reasons)})"
                if degraded_reasons
                else None
            ),
            available_features=avail_feats,
            unavailable_features=unavail_feats,
            missing_permissions=missing_perms,
            last_checked_at=now,
        )

    def _collect_sysfs_power_supplies(
        self,
    ) -> tuple[list[PowerSupplyEndpoint], bool | None, dict[str, Any] | None]:
        supplies: list[PowerSupplyEndpoint] = []
        mains_online_vals: list[bool] = []
        usb_online_vals: list[bool] = []
        battery_data: dict[str, Any] | None = None

        if not self._power_supply_root.is_dir():
            return supplies, None, None

        for entry in sorted(self._power_supply_root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            supply_type = _read_text(entry / "type") or "Unknown"
            if supply_type == "Battery":
                if battery_data is None or entry.name == "BAT0":
                    battery_data = self._read_sysfs_battery(entry)
                continue

            online_raw = _parse_int(_read_text(entry / "online"))
            online = bool(online_raw) if online_raw is not None else None
            status = _read_text(entry / "status")
            supplies.append(
                PowerSupplyEndpoint(
                    name=entry.name,
                    supply_type=supply_type,
                    online=online,
                    status=status,
                )
            )
            if online is not None:
                if supply_type == "Mains":
                    mains_online_vals.append(online)
                elif supply_type.upper().startswith("USB"):
                    usb_online_vals.append(online)

        on_ac: bool | None = None
        if mains_online_vals:
            on_ac = any(mains_online_vals)
        elif usb_online_vals:
            on_ac = any(usb_online_vals)
        return supplies, on_ac, battery_data

    @staticmethod
    def _read_sysfs_battery(bat_dir: Path) -> dict[str, Any]:
        present_raw = _parse_int(_read_text(bat_dir / "present"))
        energy_now = _parse_micro_to_unit(_read_text(bat_dir / "energy_now"))
        energy_full = _parse_micro_to_unit(_read_text(bat_dir / "energy_full"))
        energy_design = _parse_micro_to_unit(_read_text(bat_dir / "energy_full_design"))
        charge_full = _parse_micro_to_unit(_read_text(bat_dir / "charge_full"))
        charge_design = _parse_micro_to_unit(_read_text(bat_dir / "charge_full_design"))
        voltage_v = _parse_micro_to_unit(_read_text(bat_dir / "voltage_now"))
        power_now_w = _parse_micro_to_unit(_read_text(bat_dir / "power_now"))

        health_pct: float | None = None
        if energy_full is not None and energy_design is not None and energy_design > 0:
            health_pct = round(min(120.0, max(0.0, (energy_full / energy_design) * 100.0)), 2)
        elif charge_full is not None and charge_design is not None and charge_design > 0:
            health_pct = round(min(120.0, max(0.0, (charge_full / charge_design) * 100.0)), 2)

        cap_int = _parse_int(_read_text(bat_dir / "capacity"))
        pct = float(cap_int) if cap_int is not None and 0 <= cap_int <= 100 else None

        start_thresh = _parse_int(_read_text(bat_dir / "charge_control_start_threshold"))
        end_thresh = _parse_int(_read_text(bat_dir / "charge_control_end_threshold"))
        if start_thresh is not None and not (0 <= start_thresh <= 100):
            start_thresh = None
        if end_thresh is not None and not (0 <= end_thresh <= 100):
            end_thresh = None

        cycles = _parse_int(_read_text(bat_dir / "cycle_count"))
        if cycles is not None and cycles < 0:
            cycles = None

        return {
            "name": bat_dir.name,
            "present": bool(present_raw) if present_raw is not None else True,
            "manufacturer": _read_text(bat_dir / "manufacturer"),
            "model_name": _read_text(bat_dir / "model_name"),
            "technology": _read_text(bat_dir / "technology"),
            "raw_status": _read_text(bat_dir / "status"),
            "percentage": pct,
            "energy_now_wh": energy_now,
            "energy_full_wh": energy_full,
            "energy_full_design_wh": energy_design,
            "health_percent": health_pct,
            "cycle_count": cycles,
            "power_now_w": power_now_w,
            "voltage_v": voltage_v,
            "charge_start_threshold": start_thresh,
            "charge_end_threshold": end_thresh,
        }

    async def _collect_upower(self) -> tuple[dict[str, Any] | None, bool | None, FeatureCapability]:
        enum_res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.UPower",
            object_path="/org/freedesktop/UPower",
            interface="org.freedesktop.UPower",
            member="EnumerateDevices",
        )
        if not enum_res.ok:
            return (
                None,
                None,
                FeatureCapability(
                    feature="upower",
                    availability=enum_res.availability,
                    reason=enum_res.error_message,
                    source="org.freedesktop.UPower",
                ),
            )

        on_battery: bool | None = None
        on_bat_res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.UPower",
            object_path="/org/freedesktop/UPower",
            interface="org.freedesktop.DBus.Properties",
            member="Get",
            signature="ss",
            body=["org.freedesktop.UPower", "OnBattery"],
        )
        if on_bat_res.ok and isinstance(on_bat_res.value, bool):
            on_battery = on_bat_res.value

        devices = enum_res.value if isinstance(enum_res.value, list) else []
        bat_paths = [str(p) for p in devices if isinstance(p, str) and "/devices/battery_" in p]
        if not bat_paths:
            return (
                None,
                on_battery,
                FeatureCapability(
                    feature="upower",
                    availability="available",
                    reason="UPower active; no battery device reported",
                    source="org.freedesktop.UPower",
                ),
            )

        props_res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.UPower",
            object_path=bat_paths[0],
            interface="org.freedesktop.DBus.Properties",
            member="GetAll",
            signature="s",
            body=["org.freedesktop.UPower.Device"],
        )
        if not props_res.ok or not isinstance(props_res.value, dict):
            return (
                None,
                on_battery,
                FeatureCapability(
                    feature="upower",
                    availability=props_res.availability if not props_res.ok else "unknown",
                    reason=props_res.error_message,
                    source=bat_paths[0],
                ),
            )

        return (
            props_res.value,
            on_battery,
            FeatureCapability(
                feature="upower",
                availability="available",
                source=bat_paths[0],
            ),
        )

    @staticmethod
    def _build_battery_snapshot(
        sysfs_bat: dict[str, Any] | None,
        upower_props: dict[str, Any] | None,
        on_ac_power: bool | None,
    ) -> tuple[BatterySnapshot | None, FeatureCapability, FeatureCapability]:
        if sysfs_bat is None and upower_props is None:
            return (
                None,
                FeatureCapability(
                    feature="battery",
                    availability="not_detected",
                    reason="No battery detected via sysfs or UPower",
                    source="/sys/class/power_supply",
                ),
                FeatureCapability(
                    feature="battery_thresholds",
                    availability="not_detected",
                    reason="No battery present",
                    source="/sys/class/power_supply",
                ),
            )

        src = sysfs_bat or {}
        up = upower_props or {}

        upower_state_code = _as_int(up.get("State"))
        upower_state = _UPOWER_STATE_MAP.get(upower_state_code) if upower_state_code is not None else None

        pct = src.get("percentage")
        if pct is None:
            up_pct = _as_float(up.get("Percentage"))
            if up_pct is not None and 0.0 <= up_pct <= 100.0:
                pct = round(up_pct, 2)

        energy_now = src.get("energy_now_wh")
        if energy_now is None:
            up_e = _as_float(up.get("Energy"))
            energy_now = round(up_e, 4) if up_e is not None and up_e >= 0 else None

        energy_full = src.get("energy_full_wh")
        if energy_full is None:
            up_ef = _as_float(up.get("EnergyFull"))
            energy_full = round(up_ef, 4) if up_ef is not None and up_ef >= 0 else None

        energy_design = src.get("energy_full_design_wh")
        if energy_design is None:
            up_ed = _as_float(up.get("EnergyFullDesign"))
            energy_design = round(up_ed, 4) if up_ed is not None and up_ed >= 0 else None

        health_pct = src.get("health_percent")
        if health_pct is None:
            if energy_full is not None and energy_design is not None and energy_design > 0:
                health_pct = round(min(120.0, max(0.0, (energy_full / energy_design) * 100.0)), 2)
            else:
                up_cap = _as_float(up.get("Capacity"))
                if up_cap is not None and 0.0 <= up_cap <= 120.0:
                    health_pct = round(up_cap, 2)

        cycles = src.get("cycle_count")
        if cycles is None:
            up_cycles = _as_int(up.get("ChargeCycles"))
            cycles = up_cycles if up_cycles is not None and up_cycles >= 0 else None

        power_now = src.get("power_now_w")
        if power_now is None:
            up_rate = _as_float(up.get("EnergyRate"))
            power_now = round(up_rate, 4) if up_rate is not None and up_rate >= 0 else None

        voltage_v = src.get("voltage_v")
        if voltage_v is None:
            up_v = _as_float(up.get("Voltage"))
            voltage_v = round(up_v, 4) if up_v is not None and up_v >= 0 else None

        start_t = src.get("charge_start_threshold")
        if start_t is None:
            up_start = _as_int(up.get("ChargeStartThreshold"))
            start_t = up_start if up_start is not None and 0 <= up_start <= 100 else None

        end_t = src.get("charge_end_threshold")
        if end_t is None:
            up_end = _as_int(up.get("ChargeEndThreshold"))
            end_t = up_end if up_end is not None and 0 <= up_end <= 100 else None

        raw_status = src.get("raw_status")
        charge_state, threshold_pause = normalize_charge_state(
            raw_status=raw_status,
            upower_state=upower_state,
            on_ac_power=on_ac_power,
            percentage=pct,
            charge_start_threshold=start_t,
            charge_end_threshold=end_t,
        )

        present = src.get("present")
        if present is None:
            present = bool(up.get("IsPresent", True))

        battery = BatterySnapshot(
            name=str(src.get("name") or "BAT0"),
            present=bool(present),
            manufacturer=src.get("manufacturer") or (str(up["Vendor"]) if up.get("Vendor") else None),
            model_name=src.get("model_name") or (str(up["Model"]) if up.get("Model") else None),
            technology=src.get("technology"),
            raw_status=raw_status,
            upower_state=upower_state,
            charge_state=charge_state,
            threshold_controlled_pause=threshold_pause,
            percentage=pct,
            energy_now_wh=energy_now,
            energy_full_wh=energy_full,
            energy_full_design_wh=energy_design,
            health_percent=health_pct,
            cycle_count=cycles,
            power_now_w=power_now,
            voltage_v=voltage_v,
            charge_start_threshold=start_t,
            charge_end_threshold=end_t,
        )

        has_thresholds = start_t is not None or end_t is not None
        return (
            battery,
            FeatureCapability(
                feature="battery",
                availability="available",
                source="/sys/class/power_supply + org.freedesktop.UPower",
            ),
            FeatureCapability(
                feature="battery_thresholds",
                availability="available" if has_thresholds else "unsupported",
                reason=None if has_thresholds else "Battery charge thresholds not exposed by platform",
                source="/sys/class/power_supply/BAT0/charge_control_*_threshold",
            ),
        )

    async def _collect_power_profile(self) -> tuple[PowerProfileSnapshot | None, FeatureCapability]:
        res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.UPower.PowerProfiles",
            object_path="/org/freedesktop/UPower/PowerProfiles",
            interface="org.freedesktop.DBus.Properties",
            member="GetAll",
            signature="s",
            body=["org.freedesktop.UPower.PowerProfiles"],
        )
        if not res.ok or not isinstance(res.value, dict):
            return (
                None,
                FeatureCapability(
                    feature="power_profile",
                    availability=res.availability if not res.ok else "unknown",
                    reason=res.error_message,
                    source="org.freedesktop.UPower.PowerProfiles",
                ),
            )

        props = res.value
        active = str(props["ActiveProfile"]) if props.get("ActiveProfile") else None
        raw_profiles_val = props.get("Profiles")
        raw_profiles: list[Any] = raw_profiles_val if isinstance(raw_profiles_val, list) else []
        available: list[str] = []
        driver: str | None = None
        for entry in raw_profiles:
            if not isinstance(entry, dict):
                continue
            prof_name = entry.get("Profile")
            if isinstance(prof_name, str) and prof_name:
                available.append(prof_name)
                if prof_name == active and isinstance(entry.get("Driver"), str):
                    driver = entry["Driver"]
            if driver is None and isinstance(entry.get("Driver"), str):
                driver = entry["Driver"]

        return (
            PowerProfileSnapshot(
                active_profile=active,
                available_profiles=available,
                driver=driver,
            ),
            FeatureCapability(
                feature="power_profile",
                availability="available",
                source="org.freedesktop.UPower.PowerProfiles",
            ),
        )

    def _collect_cpu_power(self) -> tuple[CpuPowerInfo | None, FeatureCapability]:
        cpufreq_dir = self._cpu_root / "cpu0" / "cpufreq"
        if not cpufreq_dir.is_dir():
            return (
                None,
                FeatureCapability(
                    feature="cpu_power",
                    availability="unsupported",
                    reason="cpufreq sysfs interface not present",
                    source=str(cpufreq_dir),
                ),
            )

        driver = _read_text(cpufreq_dir / "scaling_driver")
        governor = _read_text(cpufreq_dir / "scaling_governor")
        epp = _read_text(cpufreq_dir / "energy_performance_preference")
        cur_mhz = _khz_to_mhz(_read_text(cpufreq_dir / "scaling_cur_freq"))
        if all(v is None for v in (driver, governor, epp, cur_mhz)):
            return (
                None,
                FeatureCapability(
                    feature="cpu_power",
                    availability="unsupported",
                    reason="No readable cpufreq attributes found",
                    source=str(cpufreq_dir),
                ),
            )
        return (
            CpuPowerInfo(
                scaling_driver=driver,
                scaling_governor=governor,
                energy_performance_preference=epp,
                current_freq_mhz=cur_mhz,
            ),
            FeatureCapability(
                feature="cpu_power",
                availability="available",
                source=str(cpufreq_dir),
            ),
        )
