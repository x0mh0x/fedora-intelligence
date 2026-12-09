"""M1-C1 domain models: capability vs. freshness separation and Hardware/Power/Storage schemas.

Kept strictly additive in a dedicated module so all existing M1-B models and their
serialized JSON representations in `common/models.py` remain 100% unchanged.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from fedora_intelligence.common.models import StrictModel, utc_now

# 8 availability states — strictly orthogonal to observation freshness (stale).
FeatureAvailability = Literal[
    "available",
    "unsupported",
    "not_detected",
    "permission_limited",
    "dependency_missing",
    "temporarily_unavailable",
    "disabled_by_policy",
    "unknown",
]


class FeatureCapability(StrictModel):
    """Per-feature availability report (independent of observation freshness)."""

    feature: str = Field(min_length=1, max_length=64)
    availability: FeatureAvailability
    reason: str | None = Field(default=None, max_length=256)
    source: str | None = Field(default=None, max_length=128)
    missing_permissions: list[str] = Field(default_factory=list)


def summarize_feature_capabilities(
    features: dict[str, FeatureCapability],
) -> tuple[list[str], list[str], list[str]]:
    """Summarize per-feature capabilities into CollectorCapability list fields."""
    available: list[str] = []
    unavailable: list[str] = []
    missing_perms: list[str] = []
    for name in sorted(features):
        feat = features[name]
        if feat.availability == "available":
            available.append(name)
        else:
            unavailable.append(f"{name}:{feat.availability}")
        for perm in feat.missing_permissions:
            if perm not in missing_perms:
                missing_perms.append(perm)
    return available, unavailable, missing_perms


class ObservationFreshness(StrictModel):
    """Freshness and scheduling telemetry, separated from feature capability."""

    collected_at: datetime | None = None
    last_success_at: datetime | None = None
    age_seconds: float | None = Field(default=None, ge=0.0)
    stale: bool = False
    stale_after_seconds: float = Field(gt=0.0)
    interval_seconds: float = Field(gt=0.0)
    consecutive_failures: int = Field(default=0, ge=0)
    last_duration_ms: float | None = Field(default=None, ge=0.0)
    last_error: str | None = Field(default=None, max_length=256)


# ---------------------------------------------------------------------------
# Hardware Intelligence Models (M1-C1)
# ---------------------------------------------------------------------------


class DmiInfo(StrictModel):
    """System DMI/SMBIOS identity (read-only /sys/devices/virtual/dmi/id)."""

    sys_vendor: str | None = None
    product_name: str | None = None
    product_version: str | None = None
    product_family: str | None = None
    board_name: str | None = None
    chassis_type: str | None = None
    bios_vendor: str | None = None
    bios_version: str | None = None
    bios_date: str | None = None


class CpuHardwareInfo(StrictModel):
    """CPU topology and cpufreq scaling telemetry."""

    model_name: str | None = None
    vendor_id: str | None = None
    architecture: str | None = None
    physical_cores: int | None = Field(default=None, ge=1)
    logical_cpus: int | None = Field(default=None, ge=1)
    scaling_driver: str | None = None
    scaling_governor: str | None = None
    energy_performance_preference: str | None = None
    current_freq_mhz: float | None = Field(default=None, ge=0.0)
    min_freq_mhz: float | None = Field(default=None, ge=0.0)
    max_freq_mhz: float | None = Field(default=None, ge=0.0)


class ThermalSensorReading(StrictModel):
    """Validated single hwmon temperature reading (invalid sentinels/ENXIO excluded)."""

    sensor_id: str = Field(min_length=1, max_length=96)
    driver: str = Field(min_length=1, max_length=64)
    label: str | None = None
    temp_c: float = Field(ge=-40.0, le=200.0)
    max_c: float | None = Field(default=None, ge=-40.0, le=200.0)
    crit_c: float | None = Field(default=None, ge=-40.0, le=200.0)


class ThermalZoneReading(StrictModel):
    """Kernel thermal zone temperature reading."""

    zone: str = Field(min_length=1, max_length=64)
    zone_type: str = Field(min_length=1, max_length=64)
    temp_c: float = Field(ge=-40.0, le=200.0)
    mode: str | None = None


class FanReading(StrictModel):
    """Read-only fan telemetry (rpm == 0 is valid under automatic thermal control)."""

    fan_id: str = Field(min_length=1, max_length=64)
    driver: str = Field(min_length=1, max_length=64)
    rpm: int = Field(ge=0)
    status: str | None = None
    level: str | None = None


class GpuInfo(StrictModel):
    """GPU presence and driver summary (no dGPU is represented as not_detected)."""

    drm_cards: list[str] = Field(default_factory=list)
    drivers: list[str] = Field(default_factory=list)
    discrete_gpu_detected: bool = False
    discrete_gpu_telemetry: FeatureAvailability = "not_detected"


class HardwareSnapshot(StrictModel):
    """Read-only M1-C1 hardware & thermal snapshot."""

    collected_at: datetime = Field(default_factory=utc_now)
    dmi: DmiInfo | None = None
    cpu: CpuHardwareInfo | None = None
    cpu_package_temp_c: float | None = Field(default=None, ge=-40.0, le=200.0)
    sensors: list[ThermalSensorReading] = Field(default_factory=list)
    thermal_zones: list[ThermalZoneReading] = Field(default_factory=list)
    fans: list[FanReading] = Field(default_factory=list)
    gpu: GpuInfo = Field(default_factory=GpuInfo)
    filtered_sensor_count: int = Field(default=0, ge=0)
    features: dict[str, FeatureCapability] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Power & Battery Intelligence Models (M1-C1)
# ---------------------------------------------------------------------------

NormalizedChargeState = Literal[
    "charging",
    "discharging",
    "full",
    "threshold_controlled",
    "not_charging",
    "unknown",
]


class PowerSupplyEndpoint(StrictModel):
    """AC mains or USB-C power supply presence."""

    name: str
    supply_type: str
    online: bool | None = None
    status: str | None = None


class BatterySnapshot(StrictModel):
    """Read-only battery health, cycles, thresholds, and normalized charge state."""

    name: str = "BAT0"
    present: bool = True
    manufacturer: str | None = None
    model_name: str | None = None
    technology: str | None = None
    raw_status: str | None = None
    upower_state: str | None = None
    charge_state: NormalizedChargeState = "unknown"
    threshold_controlled_pause: bool = False
    percentage: float | None = Field(default=None, ge=0.0, le=100.0)
    energy_now_wh: float | None = Field(default=None, ge=0.0)
    energy_full_wh: float | None = Field(default=None, ge=0.0)
    energy_full_design_wh: float | None = Field(default=None, ge=0.0)
    health_percent: float | None = Field(default=None, ge=0.0, le=120.0)
    cycle_count: int | None = Field(default=None, ge=0)
    power_now_w: float | None = Field(default=None, ge=0.0)
    voltage_v: float | None = Field(default=None, ge=0.0)
    charge_start_threshold: int | None = Field(default=None, ge=0, le=100)
    charge_end_threshold: int | None = Field(default=None, ge=0, le=100)


class PowerProfileSnapshot(StrictModel):
    """Strictly read-only UPower.PowerProfiles / TuneD profile state."""

    active_profile: str | None = None
    available_profiles: list[str] = Field(default_factory=list)
    driver: str | None = None


class CpuPowerInfo(StrictModel):
    """Read-only CPU power/frequency policy state."""

    scaling_driver: str | None = None
    scaling_governor: str | None = None
    energy_performance_preference: str | None = None
    current_freq_mhz: float | None = Field(default=None, ge=0.0)


class PowerSnapshot(StrictModel):
    """Read-only M1-C1 power & battery snapshot."""

    collected_at: datetime = Field(default_factory=utc_now)
    on_ac_power: bool | None = None
    power_supplies: list[PowerSupplyEndpoint] = Field(default_factory=list)
    battery: BatterySnapshot | None = None
    power_profile: PowerProfileSnapshot | None = None
    cpu_power: CpuPowerInfo | None = None
    features: dict[str, FeatureCapability] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Storage & NVMe Intelligence Models (M1-C1)
# ---------------------------------------------------------------------------

NvmeHealthClassification = Literal[
    "healthy",
    "attention",
    "warning",
    "critical",
    "unknown",
]


class BlockDeviceInfo(StrictModel):
    """Read-only block device identity and capacity."""

    name: str
    model: str | None = None
    size_bytes: int | None = Field(default=None, ge=0)
    rotational: bool | None = None
    removable: bool | None = None
    transport: str | None = None


class MountUsageInfo(StrictModel):
    """Read-only filesystem mount capacity via /proc/mounts + os.statvfs."""

    mountpoint: str
    device: str
    fstype: str
    total_bytes: int = Field(ge=0)
    used_bytes: int = Field(ge=0)
    available_bytes: int = Field(ge=0)
    used_percent: float = Field(ge=0.0, le=100.0)


class NvmeSmartAttributes(StrictModel):
    """Preserved raw NVMe SMART counters from UDisks2.NVMe.Controller."""

    temperature_c: float | None = Field(default=None, ge=-40.0, le=200.0)
    warning_temp_c: float | None = Field(default=None, ge=-40.0, le=200.0)
    critical_warnings: list[str] = Field(default_factory=list)
    available_spare_percent: int | None = Field(default=None, ge=0, le=100)
    spare_threshold_percent: int | None = Field(default=None, ge=0, le=100)
    percent_used: int | None = Field(default=None, ge=0, le=255)
    media_errors: int | None = Field(default=None, ge=0)
    num_err_log_entries: int | None = Field(default=None, ge=0)
    power_on_hours: int | None = Field(default=None, ge=0)
    power_cycles: int | None = Field(default=None, ge=0)
    unsafe_shutdowns: int | None = Field(default=None, ge=0)
    total_data_read_bytes: int | None = Field(default=None, ge=0)
    total_data_written_bytes: int | None = Field(default=None, ge=0)
    selftest_status: str | None = None
    smart_updated_epoch: int | None = Field(default=None, ge=0)


class NvmeHealthAssessment(StrictModel):
    """Conservative, attribute-separated NVMe health interpretation.

    A nonzero historical media_errors counter alone yields `attention`, never
    an automatic `critical` classification without active critical warnings or
    spare/wear exhaustion.
    """

    classification: NvmeHealthClassification
    active_critical_warnings: bool = False
    spare_below_threshold: bool = False
    high_wear: bool = False
    historical_media_errors_present: bool = False
    elevated_temperature: bool = False
    notes: list[str] = Field(default_factory=list)


class NvmeDriveInfo(StrictModel):
    """NVMe drive identity + UDisks2 SMART telemetry."""

    drive_path: str
    model: str | None = None
    size_bytes: int | None = Field(default=None, ge=0)
    controller_state: str | None = None
    smart: NvmeSmartAttributes
    health: NvmeHealthAssessment


class SnapperConfigInfo(StrictModel):
    """Read-only Snapper configuration metadata from org.opensuse.Snapper.ListConfigs."""

    config_name: str
    subvolume: str
    fstype: str | None = None


class SnapperStatusInfo(StrictModel):
    """Snapper configuration presence and explicit snapshot-listing capability."""

    configs_availability: FeatureAvailability
    snapshots_availability: FeatureAvailability
    snapshots_reason: str | None = None
    configs: list[SnapperConfigInfo] = Field(default_factory=list)
    snapshot_counts: dict[str, int | None] = Field(default_factory=dict)


class StorageSnapshot(StrictModel):
    """Read-only M1-C1 storage & NVMe SMART snapshot."""

    collected_at: datetime = Field(default_factory=utc_now)
    block_devices: list[BlockDeviceInfo] = Field(default_factory=list)
    mounts: list[MountUsageInfo] = Field(default_factory=list)
    nvme_drives: list[NvmeDriveInfo] = Field(default_factory=list)
    snapper: SnapperStatusInfo | None = None
    features: dict[str, FeatureCapability] = Field(default_factory=dict)
