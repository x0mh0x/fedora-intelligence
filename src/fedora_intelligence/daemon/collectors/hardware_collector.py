"""Read-only M1-C1 HardwareCollector: DMI, CPU topology/scaling, hwmon, thermal zones, fans, GPU.

Hardware-specific safeguards verified on ThinkPad X1 Carbon Gen 5 (Fedora 45):
- Individual sensor read errors (such as ENXIO on ThinkPad hwmon GPU channel) are filtered
  per-sensor without failing the collector.
- Implausible sensor thresholds/readings (such as NVMe 65261.85°C sentinel or -128°C inactive
  channels) are rejected outside [-40.0, 200.0] °C.
- Inactive ThinkPad ACPI zero-value channels (temp3..temp8 == 0) are excluded.
- Fan RPM == 0 under automatic thermal control is valid and never treated as a fault.
- Absence of a discrete GPU is represented as `discrete_gpu: not_detected`, not a collector failure.
"""

from __future__ import annotations

import platform
import re
from collections.abc import Callable
from pathlib import Path

from fedora_intelligence.common.models import CollectorCapability, utc_now
from fedora_intelligence.common.models_m1c import (
    CpuHardwareInfo,
    DmiInfo,
    FanReading,
    FeatureAvailability,
    FeatureCapability,
    GpuInfo,
    HardwareSnapshot,
    ThermalSensorReading,
    ThermalZoneReading,
    summarize_feature_capabilities,
)
from fedora_intelligence.daemon.collectors.base import BaseCollector

MIN_PLAUSIBLE_TEMP_C = -40.0
MAX_PLAUSIBLE_TEMP_C = 200.0

_TEMP_INPUT_RE = re.compile(r"^temp(\d+)_input$")
_FAN_INPUT_RE = re.compile(r"^fan(\d+)_input$")
_DRM_CARD_RE = re.compile(r"^card(\d+)$")

_DISCRETE_GPU_DRIVERS = frozenset({"nvidia", "nouveau", "amdgpu", "radeon"})


def _read_text(path: Path) -> tuple[str | None, OSError | None]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip(), None
    except OSError as exc:
        return None, exc


def _millideg_to_c(raw: str | None) -> tuple[float | None, bool]:
    """Parse millidegree Celsius string.

    Returns (temp_c, was_implausible_numeric).
    """
    if raw is None or raw == "":
        return None, False
    try:
        val = int(raw) / 1000.0
    except ValueError:
        return None, True
    if not (MIN_PLAUSIBLE_TEMP_C <= val <= MAX_PLAUSIBLE_TEMP_C):
        return None, True
    return round(val, 2), False


def _khz_to_mhz(raw: str | None) -> float | None:
    if raw is None or raw == "":
        return None
    try:
        khz = int(raw)
    except ValueError:
        return None
    if khz < 0:
        return None
    return round(khz / 1000.0, 2)


def _natural_index(path: Path, pattern: re.Pattern[str]) -> int:
    match = pattern.match(path.name)
    return int(match.group(1)) if match else 0


class HardwareCollector(BaseCollector[HardwareSnapshot]):
    """Read-only hardware, CPU scaling, thermal, fan, and GPU presence collector."""

    name = "hardware"

    def __init__(
        self,
        *,
        dmi_root: Path = Path("/sys/devices/virtual/dmi/id"),
        cpu_root: Path = Path("/sys/devices/system/cpu"),
        hwmon_root: Path = Path("/sys/class/hwmon"),
        thermal_root: Path = Path("/sys/class/thermal"),
        ibm_acpi_root: Path = Path("/proc/acpi/ibm"),
        drm_root: Path = Path("/sys/class/drm"),
        proc_cpuinfo_path: Path = Path("/proc/cpuinfo"),
        architecture_fn: Callable[[], str] = platform.machine,
    ) -> None:
        self._dmi_root = dmi_root
        self._cpu_root = cpu_root
        self._hwmon_root = hwmon_root
        self._thermal_root = thermal_root
        self._ibm_acpi_root = ibm_acpi_root
        self._drm_root = drm_root
        self._proc_cpuinfo_path = proc_cpuinfo_path
        self._architecture_fn = architecture_fn

    async def collect(self) -> tuple[HardwareSnapshot | None, CollectorCapability]:
        now = utc_now()
        features: dict[str, FeatureCapability] = {}
        filtered_count = 0

        dmi, dmi_feat = self._collect_dmi()
        features["dmi"] = dmi_feat

        cpu, topo_feat, scaling_feat = self._collect_cpu()
        features["cpu_topology"] = topo_feat
        features["cpu_scaling"] = scaling_feat

        ibm_fan_meta = self._read_ibm_fan_meta()
        sensors, fans, hwmon_filtered, hwmon_feat, fan_feat = self._collect_hwmon(ibm_fan_meta)
        filtered_count += hwmon_filtered
        features["hwmon_sensors"] = hwmon_feat
        features["fan_telemetry"] = fan_feat

        thermal_zones, tz_filtered, tz_feat = self._collect_thermal_zones()
        filtered_count += tz_filtered
        features["thermal_zones"] = tz_feat

        gpu, gpu_feat, dgpu_feat = self._collect_gpu()
        features["gpu"] = gpu_feat
        features["discrete_gpu"] = dgpu_feat

        cpu_package_temp_c = self._select_cpu_package_temp(sensors, thermal_zones)

        core_available = [f.availability == "available" for f in (dmi_feat, topo_feat, hwmon_feat, tz_feat)]
        if not any(core_available):
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="No hardware telemetry sources (DMI, CPU, hwmon, thermal zones) were readable",
                last_checked_at=now,
            )

        snapshot = HardwareSnapshot(
            collected_at=now,
            dmi=dmi,
            cpu=cpu,
            cpu_package_temp_c=cpu_package_temp_c,
            sensors=sensors,
            thermal_zones=thermal_zones,
            fans=fans,
            gpu=gpu,
            filtered_sensor_count=filtered_count,
            features=features,
        )

        # Missing discrete GPU or zero fan RPM never degrades the collector.
        has_cpu = topo_feat.availability == "available"
        has_thermal = hwmon_feat.availability == "available" or tz_feat.availability == "available"
        if has_cpu and has_thermal:
            cap_status: str = "available"
            cap_reason: str | None = None
        else:
            cap_status = "degraded"
            missing = [k for k, v in (("cpu_topology", has_cpu), ("thermal", has_thermal)) if not v]
            cap_reason = f"Partial hardware telemetry unavailable: {', '.join(missing)}"

        avail_feats, unavail_feats, missing_perms = summarize_feature_capabilities(features)
        return snapshot, CollectorCapability(
            collector=self.name,
            status="available" if cap_status == "available" else "degraded",
            reason=cap_reason,
            available_features=avail_feats,
            unavailable_features=unavail_feats,
            missing_permissions=missing_perms,
            last_checked_at=now,
        )

    def _collect_dmi(self) -> tuple[DmiInfo | None, FeatureCapability]:
        if not self._dmi_root.is_dir():
            return None, FeatureCapability(
                feature="dmi",
                availability="not_detected",
                reason="DMI sysfs directory not present",
                source=str(self._dmi_root),
            )

        field_names = (
            "sys_vendor",
            "product_name",
            "product_version",
            "product_family",
            "board_name",
            "chassis_type",
            "bios_vendor",
            "bios_version",
            "bios_date",
        )
        values: dict[str, str | None] = {}
        perm_errors = 0
        for field in field_names:
            text, err = _read_text(self._dmi_root / field)
            if err is not None and isinstance(err, PermissionError):
                perm_errors += 1
            values[field] = text if text else None

        if any(v is not None for v in values.values()):
            return DmiInfo(**values), FeatureCapability(
                feature="dmi",
                availability="available",
                source=str(self._dmi_root),
            )
        if perm_errors > 0:
            return None, FeatureCapability(
                feature="dmi",
                availability="permission_limited",
                reason="DMI identity attributes denied read access",
                source=str(self._dmi_root),
            )
        return None, FeatureCapability(
            feature="dmi",
            availability="not_detected",
            reason="No readable DMI attributes found",
            source=str(self._dmi_root),
        )

    def _collect_cpu(self) -> tuple[CpuHardwareInfo | None, FeatureCapability, FeatureCapability]:
        model_name: str | None = None
        vendor_id: str | None = None
        logical_count = 0
        core_pairs: set[tuple[str, str]] = set()

        cpuinfo_text, cpuinfo_err = _read_text(self._proc_cpuinfo_path)
        if cpuinfo_text:
            current_phys: str | None = None
            current_core: str | None = None
            for line in cpuinfo_text.splitlines():
                if not line.strip():
                    if current_phys is not None and current_core is not None:
                        core_pairs.add((current_phys, current_core))
                    current_phys = None
                    current_core = None
                    continue
                if ":" not in line:
                    continue
                key, _, val = line.partition(":")
                key_s = key.strip().lower()
                val_s = val.strip()
                if key_s == "processor":
                    logical_count += 1
                elif key_s == "model name" and model_name is None and val_s:
                    model_name = val_s
                elif key_s == "vendor_id" and vendor_id is None and val_s:
                    vendor_id = val_s
                elif key_s == "physical id":
                    current_phys = val_s
                elif key_s == "core id":
                    current_core = val_s
            if current_phys is not None and current_core is not None:
                core_pairs.add((current_phys, current_core))

        physical_cores = len(core_pairs) if core_pairs else (logical_count if logical_count > 0 else None)
        logical_cpus = logical_count if logical_count > 0 else None
        architecture = self._architecture_fn() or None

        cpufreq_dir = self._cpu_root / "cpu0" / "cpufreq"
        scaling_driver: str | None = None
        scaling_governor: str | None = None
        epp: str | None = None
        cur_mhz: float | None = None
        min_mhz: float | None = None
        max_mhz: float | None = None

        if cpufreq_dir.is_dir():
            scaling_driver = _read_text(cpufreq_dir / "scaling_driver")[0] or None
            scaling_governor = _read_text(cpufreq_dir / "scaling_governor")[0] or None
            epp = _read_text(cpufreq_dir / "energy_performance_preference")[0] or None
            cur_mhz = _khz_to_mhz(_read_text(cpufreq_dir / "scaling_cur_freq")[0])
            min_mhz = _khz_to_mhz(
                _read_text(cpufreq_dir / "scaling_min_freq")[0]
                or _read_text(cpufreq_dir / "cpuinfo_min_freq")[0]
            )
            max_mhz = _khz_to_mhz(
                _read_text(cpufreq_dir / "scaling_max_freq")[0]
                or _read_text(cpufreq_dir / "cpuinfo_max_freq")[0]
            )

        has_topo = any(v is not None for v in (model_name, vendor_id, logical_cpus))
        has_scaling = any(v is not None for v in (scaling_driver, scaling_governor, cur_mhz, max_mhz))

        topo_feat = FeatureCapability(
            feature="cpu_topology",
            availability="available"
            if has_topo
            else ("permission_limited" if isinstance(cpuinfo_err, PermissionError) else "not_detected"),
            reason=None if has_topo else "Unable to read CPU topology from /proc/cpuinfo",
            source=str(self._proc_cpuinfo_path),
        )
        scaling_feat = FeatureCapability(
            feature="cpu_scaling",
            availability="available" if has_scaling else "unsupported",
            reason=None if has_scaling else "cpufreq sysfs interface not exposed",
            source=str(cpufreq_dir),
        )

        if not has_topo and not has_scaling:
            return None, topo_feat, scaling_feat

        return (
            CpuHardwareInfo(
                model_name=model_name,
                vendor_id=vendor_id,
                architecture=architecture,
                physical_cores=physical_cores,
                logical_cpus=logical_cpus,
                scaling_driver=scaling_driver,
                scaling_governor=scaling_governor,
                energy_performance_preference=epp,
                current_freq_mhz=cur_mhz,
                min_freq_mhz=min_mhz,
                max_freq_mhz=max_mhz,
            ),
            topo_feat,
            scaling_feat,
        )

    def _read_ibm_fan_meta(self) -> tuple[str | None, str | None, int | None]:
        """Read optional /proc/acpi/ibm/fan status, level, and speed."""
        text, _ = _read_text(self._ibm_acpi_root / "fan")
        if not text:
            return None, None, None
        status: str | None = None
        level: str | None = None
        speed: int | None = None
        for line in text.splitlines():
            if ":" not in line:
                continue
            key, _, val = line.partition(":")
            key_s = key.strip().lower()
            val_s = val.strip()
            if key_s == "status" and val_s:
                status = val_s
            elif key_s == "level" and val_s:
                level = val_s
            elif key_s == "speed":
                try:
                    parsed = int(val_s)
                    if parsed >= 0:
                        speed = parsed
                except ValueError:
                    pass
        return status, level, speed

    def _collect_hwmon(
        self,
        ibm_fan_meta: tuple[str | None, str | None, int | None],
    ) -> tuple[
        list[ThermalSensorReading],
        list[FanReading],
        int,
        FeatureCapability,
        FeatureCapability,
    ]:
        sensors: list[ThermalSensorReading] = []
        fans: list[FanReading] = []
        filtered_count = 0
        ibm_status, ibm_level, ibm_speed = ibm_fan_meta

        if self._hwmon_root.is_dir():
            hwmon_dirs = sorted(
                (p for p in self._hwmon_root.iterdir() if p.is_dir() and p.name.startswith("hwmon")),
                key=lambda p: p.name,
            )
            for hwmon_dir in hwmon_dirs:
                driver = _read_text(hwmon_dir / "name")[0] or hwmon_dir.name
                entries = list(hwmon_dir.iterdir())

                temp_inputs = sorted(
                    (p for p in entries if _TEMP_INPUT_RE.match(p.name)),
                    key=lambda p: _natural_index(p, _TEMP_INPUT_RE),
                )
                for temp_path in temp_inputs:
                    idx = _natural_index(temp_path, _TEMP_INPUT_RE)
                    raw_val, err = _read_text(temp_path)
                    if err is not None:
                        # Expected on ThinkPad ACPI GPU channel (ENXIO) or inactive channels.
                        filtered_count += 1
                        continue
                    temp_c, implausible = _millideg_to_c(raw_val)
                    if temp_c is None or implausible:
                        filtered_count += 1
                        continue
                    # ThinkPad ACPI exposes inactive thermal channels as exact 0.0°C.
                    if driver == "thinkpad" and temp_c == 0.0:
                        filtered_count += 1
                        continue

                    label = _read_text(hwmon_dir / f"temp{idx}_label")[0] or None
                    max_raw = _read_text(hwmon_dir / f"temp{idx}_max")[0]
                    max_c, max_bad = _millideg_to_c(max_raw)
                    if max_bad:
                        # Reject NVMe sentinel thresholds (e.g., 65261.85°C).
                        filtered_count += 1
                    crit_raw = _read_text(hwmon_dir / f"temp{idx}_crit")[0]
                    crit_c, crit_bad = _millideg_to_c(crit_raw)
                    if crit_bad:
                        filtered_count += 1

                    sensors.append(
                        ThermalSensorReading(
                            sensor_id=f"{hwmon_dir.name}:temp{idx}",
                            driver=driver,
                            label=label,
                            temp_c=temp_c,
                            max_c=max_c,
                            crit_c=crit_c,
                        )
                    )

                fan_inputs = sorted(
                    (p for p in entries if _FAN_INPUT_RE.match(p.name)),
                    key=lambda p: _natural_index(p, _FAN_INPUT_RE),
                )
                for fan_path in fan_inputs:
                    idx = _natural_index(fan_path, _FAN_INPUT_RE)
                    raw_rpm, err = _read_text(fan_path)
                    if err is not None or raw_rpm is None:
                        filtered_count += 1
                        continue
                    try:
                        rpm = int(raw_rpm)
                    except ValueError:
                        filtered_count += 1
                        continue
                    if rpm < 0:
                        filtered_count += 1
                        continue
                    fans.append(
                        FanReading(
                            fan_id=f"{hwmon_dir.name}:fan{idx}",
                            driver=driver,
                            rpm=rpm,
                            status=ibm_status if driver == "thinkpad" else None,
                            level=ibm_level if driver == "thinkpad" else None,
                        )
                    )

        if not fans and ibm_speed is not None:
            fans.append(
                FanReading(
                    fan_id="ibm_acpi:fan1",
                    driver="thinkpad_acpi",
                    rpm=ibm_speed,
                    status=ibm_status,
                    level=ibm_level,
                )
            )

        hwmon_feat = FeatureCapability(
            feature="hwmon_sensors",
            availability="available" if sensors else "not_detected",
            reason=None if sensors else "No valid hwmon thermal sensors readable",
            source=str(self._hwmon_root),
        )
        fan_feat = FeatureCapability(
            feature="fan_telemetry",
            availability="available" if fans else "not_detected",
            reason=None if fans else "No fan RPM telemetry sensors detected",
            source=str(self._hwmon_root),
        )
        return sensors, fans, filtered_count, hwmon_feat, fan_feat

    def _collect_thermal_zones(self) -> tuple[list[ThermalZoneReading], int, FeatureCapability]:
        zones: list[ThermalZoneReading] = []
        filtered_count = 0
        if self._thermal_root.is_dir():
            zone_dirs = sorted(
                (p for p in self._thermal_root.iterdir() if p.is_dir() and p.name.startswith("thermal_zone")),
                key=lambda p: p.name,
            )
            for zone_dir in zone_dirs:
                zone_type = _read_text(zone_dir / "type")[0] or zone_dir.name
                raw_temp, err = _read_text(zone_dir / "temp")
                if err is not None:
                    filtered_count += 1
                    continue
                temp_c, implausible = _millideg_to_c(raw_temp)
                if temp_c is None or implausible:
                    filtered_count += 1
                    continue
                mode = _read_text(zone_dir / "mode")[0] or None
                zones.append(
                    ThermalZoneReading(
                        zone=zone_dir.name,
                        zone_type=zone_type,
                        temp_c=temp_c,
                        mode=mode,
                    )
                )

        feat = FeatureCapability(
            feature="thermal_zones",
            availability="available" if zones else "not_detected",
            reason=None if zones else "No readable kernel thermal zones found",
            source=str(self._thermal_root),
        )
        return zones, filtered_count, feat

    def _collect_gpu(self) -> tuple[GpuInfo, FeatureCapability, FeatureCapability]:
        cards: list[str] = []
        drivers: list[str] = []
        discrete_detected = False

        if self._drm_root.is_dir():
            card_dirs = sorted(
                (p for p in self._drm_root.iterdir() if p.is_dir() and _DRM_CARD_RE.match(p.name)),
                key=lambda p: _natural_index(p, _DRM_CARD_RE),
            )
            for card_dir in card_dirs:
                cards.append(card_dir.name)
                uevent_text, _ = _read_text(card_dir / "device" / "uevent")
                driver: str | None = None
                if uevent_text:
                    for line in uevent_text.splitlines():
                        if line.startswith("DRIVER="):
                            driver = line.split("=", 1)[1].strip()
                            break
                if driver:
                    if driver not in drivers:
                        drivers.append(driver)
                    if driver.lower() in _DISCRETE_GPU_DRIVERS:
                        discrete_detected = True

        dgpu_availability: FeatureAvailability = "available" if discrete_detected else "not_detected"
        gpu_info = GpuInfo(
            drm_cards=cards,
            drivers=drivers,
            discrete_gpu_detected=discrete_detected,
            discrete_gpu_telemetry=dgpu_availability,
        )
        gpu_feat = FeatureCapability(
            feature="gpu",
            availability="available" if cards else "not_detected",
            reason=None if cards else "No DRM graphics devices detected",
            source=str(self._drm_root),
        )
        dgpu_feat = FeatureCapability(
            feature="discrete_gpu",
            availability=dgpu_availability,
            reason=None if discrete_detected else "No discrete GPU detected on this system",
            source=str(self._drm_root),
        )
        return gpu_info, gpu_feat, dgpu_feat

    @staticmethod
    def _select_cpu_package_temp(
        sensors: list[ThermalSensorReading],
        zones: list[ThermalZoneReading],
    ) -> float | None:
        for sensor in sensors:
            if sensor.driver == "coretemp" and (sensor.label or "").lower() == "package id 0":
                return sensor.temp_c
        for zone in zones:
            if zone.zone_type == "x86_pkg_temp":
                return zone.temp_c
        for sensor in sensors:
            if sensor.driver == "thinkpad" and (sensor.label or "").lower() == "cpu":
                return sensor.temp_c
        for sensor in sensors:
            if sensor.driver == "coretemp":
                return sensor.temp_c
        return None
