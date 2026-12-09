"""Read-only M1-C1 StorageCollector: block devices, mounts, UDisks2 NVMe SMART, Snapper.

Security & domain guarantees:
- NVMe SMART is collected exclusively via the verified unprivileged read-only D-Bus interface
  `org.freedesktop.UDisks2.NVMe.Controller.SmartGetAttributes({})`.
- NEVER accesses raw `/dev/nvme*` devices, NEVER runs `smartctl`/`nvme-cli`, NEVER invokes
  `SmartUpdate` or `SmartSelftestStart`, and NEVER modifies mounts, filesystems, or snapshots.
- Conservative NVMe health interpretation: historical nonzero `media_errors` or
  `num_err_log_entries` alone yields `attention`, NEVER an automatic `critical` classification.
- If Snapper `ListSnapshots` returns permission denied, reports `permission_limited` with
  `snapshot_counts[cfg] = None` (NEVER fabricates `0` snapshots).
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fedora_intelligence.common.models import CollectorCapability, utc_now
from fedora_intelligence.common.models_m1c import (
    BlockDeviceInfo,
    FeatureAvailability,
    FeatureCapability,
    MountUsageInfo,
    NvmeDriveInfo,
    NvmeHealthAssessment,
    NvmeHealthClassification,
    NvmeSmartAttributes,
    SnapperConfigInfo,
    SnapperStatusInfo,
    StorageSnapshot,
    summarize_feature_capabilities,
)
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.collectors.dbus_client import ReadOnlyDbusClient

_PSEUDO_FS_TYPES = frozenset(
    {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fuse.gvfsd-fuse",
        "fuse.portal",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "nsfs",
        "overlay",
        "proc",
        "pstore",
        "ramfs",
        "rpc_pipefs",
        "securityfs",
        "selinuxfs",
        "squashfs",
        "sysfs",
        "tmpfs",
        "tracefs",
    }
)

_IGNORED_MOUNT_PREFIXES = ("/proc", "/sys", "/dev", "/run/user")


def _read_text(path: Path) -> str | None:
    try:
        val = path.read_text(encoding="utf-8", errors="replace").strip()
        return val if val else None
    except OSError:
        return None


def _parse_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        try:
            return int(val.strip())
        except ValueError:
            return None
    return None


def _kelvin_to_c(val: Any) -> float | None:
    """Convert NVMe/UDisks2 Kelvin temperature into Celsius, filtering invalid sentinels."""
    if isinstance(val, bool) or val is None:
        return None
    if not isinstance(val, (int, float)):
        return None
    if val <= 0:
        return None
    temp_c = float(val) - 273.15
    if not (-40.0 <= temp_c <= 200.0):
        return None
    return round(temp_c, 2)


def _unescape_mount_field(field: str) -> str:
    return field.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def _infer_transport(block_name: str) -> str | None:
    if block_name.startswith("nvme"):
        return "nvme"
    if block_name.startswith("zram"):
        return "zram"
    if block_name.startswith("dm-"):
        return "dm"
    if block_name.startswith("vd"):
        return "virtio"
    if block_name.startswith("mmcblk"):
        return "mmc"
    if block_name.startswith("sd"):
        return "sata_or_scsi"
    return None


def assess_nvme_health(smart: NvmeSmartAttributes, *, has_smart_data: bool) -> NvmeHealthAssessment:
    """Conservative, attribute-separated NVMe health interpretation.

    - `critical`: active critical warnings OR spare <= threshold OR wear >= 95%.
    - `warning`: wear >= 80% OR temperature >= warning threshold.
    - `attention`: nonzero historical media_errors or num_err_log_entries alone
      (never escalates automatically to `critical` without active warnings/exhaustion).
    - `healthy`: SMART counters present with no triggered conditions.
    - `unknown`: SMART counters unavailable.
    """
    notes: list[str] = []
    if not has_smart_data:
        return NvmeHealthAssessment(
            classification="unknown",
            notes=["NVMe SMART attributes unavailable"],
        )

    active_critical = len(smart.critical_warnings) > 0
    if active_critical:
        notes.append(f"Active NVMe critical warnings: {', '.join(smart.critical_warnings)}")

    spare_low = (
        smart.available_spare_percent is not None
        and smart.spare_threshold_percent is not None
        and smart.available_spare_percent <= smart.spare_threshold_percent
    )
    if spare_low:
        notes.append(
            f"Available spare ({smart.available_spare_percent}%) at or below "
            f"threshold ({smart.spare_threshold_percent}%)"
        )

    wear_critical = smart.percent_used is not None and smart.percent_used >= 95
    high_wear = smart.percent_used is not None and smart.percent_used >= 80
    if wear_critical:
        notes.append(f"Estimated NVMe endurance nearly exhausted ({smart.percent_used}% used)")
    elif high_wear:
        notes.append(f"Elevated NVMe wear ({smart.percent_used}% used)")

    elevated_temp = (
        smart.temperature_c is not None
        and smart.warning_temp_c is not None
        and smart.temperature_c >= smart.warning_temp_c
    )
    if elevated_temp:
        notes.append(
            f"NVMe temperature ({smart.temperature_c}°C) at or above warning threshold "
            f"({smart.warning_temp_c}°C)"
        )

    historical_media_errors = smart.media_errors is not None and smart.media_errors > 0
    if historical_media_errors:
        notes.append(
            f"Historical media_errors counter is {smart.media_errors}; "
            "preserved for monitoring without automatic critical classification"
        )

    has_err_log = smart.num_err_log_entries is not None and smart.num_err_log_entries > 0
    if has_err_log:
        notes.append(f"Historical SMART error log entries: {smart.num_err_log_entries}")

    classification: NvmeHealthClassification
    if active_critical or spare_low or wear_critical:
        classification = "critical"
    elif high_wear or elevated_temp:
        classification = "warning"
    elif historical_media_errors or has_err_log:
        classification = "attention"
    else:
        classification = "healthy"

    return NvmeHealthAssessment(
        classification=classification,
        active_critical_warnings=active_critical,
        spare_below_threshold=spare_low,
        high_wear=high_wear,
        historical_media_errors_present=historical_media_errors,
        elevated_temperature=elevated_temp,
        notes=notes,
    )


class StorageCollector(BaseCollector[StorageSnapshot]):
    """Read-only block device, mount capacity, UDisks2 NVMe SMART, and Snapper collector."""

    name = "storage"

    def __init__(
        self,
        *,
        dbus_client: ReadOnlyDbusClient | None = None,
        sys_block_root: Path = Path("/sys/block"),
        mounts_path: Path = Path("/proc/mounts"),
        statvfs_fn: Callable[[str], os.statvfs_result] = os.statvfs,
    ) -> None:
        self._dbus = dbus_client or ReadOnlyDbusClient()
        self._sys_block_root = sys_block_root
        self._mounts_path = mounts_path
        self._statvfs_fn = statvfs_fn

    async def collect(self) -> tuple[StorageSnapshot | None, CollectorCapability]:
        now = utc_now()
        features: dict[str, FeatureCapability] = {}

        block_devices, block_feat = self._collect_block_devices()
        features["block_devices"] = block_feat

        mounts, mount_feat = self._collect_mounts()
        features["mounts"] = mount_feat

        nvme_drives, nvme_feat = await self._collect_nvme_smart()
        features["nvme_smart"] = nvme_feat

        snapper, snap_cfg_feat, snap_list_feat = await self._collect_snapper()
        features["snapper_configs"] = snap_cfg_feat
        features["snapper_snapshots"] = snap_list_feat

        has_btrfs = any(m.fstype == "btrfs" for m in mounts)
        if has_btrfs:
            features["btrfs_chunk_detail"] = FeatureCapability(
                feature="btrfs_chunk_detail",
                availability="permission_limited",
                reason="Detailed Btrfs chunk allocation requires privileged root ioctl",
                source="btrfs",
                missing_permissions=["CAP_SYS_ADMIN"],
            )

        if not block_devices and not mounts and not nvme_drives:
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="No block device, mount, or NVMe SMART telemetry was readable",
                last_checked_at=now,
            )

        snapshot = StorageSnapshot(
            collected_at=now,
            block_devices=block_devices,
            mounts=mounts,
            nvme_drives=nvme_drives,
            snapper=snapper,
            features=features,
        )

        has_nvme_block = any(d.transport == "nvme" for d in block_devices)
        degraded_reasons: list[str] = []
        if has_nvme_block and nvme_feat.availability not in ("available", "not_detected"):
            degraded_reasons.append(f"nvme_smart:{nvme_feat.availability}")
        if mount_feat.availability != "available":
            degraded_reasons.append(f"mounts:{mount_feat.availability}")

        avail_feats, unavail_feats, missing_perms = summarize_feature_capabilities(features)
        return snapshot, CollectorCapability(
            collector=self.name,
            status="degraded" if degraded_reasons else "available",
            reason=(
                f"Partial storage telemetry degraded ({', '.join(degraded_reasons)})"
                if degraded_reasons
                else None
            ),
            available_features=avail_feats,
            unavailable_features=unavail_feats,
            missing_permissions=missing_perms,
            last_checked_at=now,
        )

    def _collect_block_devices(self) -> tuple[list[BlockDeviceInfo], FeatureCapability]:
        devices: list[BlockDeviceInfo] = []
        if not self._sys_block_root.is_dir():
            return devices, FeatureCapability(
                feature="block_devices",
                availability="not_detected",
                reason="sysfs block directory not present",
                source=str(self._sys_block_root),
            )

        for entry in sorted(self._sys_block_root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            name = entry.name
            if name.startswith(("loop", "ram")):
                continue
            sectors = _parse_int(_read_text(entry / "size"))
            size_bytes = sectors * 512 if sectors is not None and sectors >= 0 else None
            rot_raw = _parse_int(_read_text(entry / "queue" / "rotational"))
            rem_raw = _parse_int(_read_text(entry / "removable"))
            model = _read_text(entry / "device" / "model")
            devices.append(
                BlockDeviceInfo(
                    name=name,
                    model=model,
                    size_bytes=size_bytes,
                    rotational=bool(rot_raw) if rot_raw is not None else None,
                    removable=bool(rem_raw) if rem_raw is not None else None,
                    transport=_infer_transport(name),
                )
            )

        return devices, FeatureCapability(
            feature="block_devices",
            availability="available" if devices else "not_detected",
            reason=None if devices else "No physical or virtual block devices detected",
            source=str(self._sys_block_root),
        )

    def _collect_mounts(self) -> tuple[list[MountUsageInfo], FeatureCapability]:
        mounts: list[MountUsageInfo] = []
        raw_text = _read_text(self._mounts_path)
        if not raw_text:
            return mounts, FeatureCapability(
                feature="mounts",
                availability="not_detected",
                reason="Unable to read mount table",
                source=str(self._mounts_path),
            )

        seen_mountpoints: set[str] = set()
        for line in raw_text.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            device = _unescape_mount_field(parts[0])
            mountpoint = _unescape_mount_field(parts[1])
            fstype = parts[2]
            if fstype in _PSEUDO_FS_TYPES:
                continue
            if any(
                mountpoint == prefix or mountpoint.startswith(f"{prefix}/")
                for prefix in _IGNORED_MOUNT_PREFIXES
            ):
                continue
            if mountpoint in seen_mountpoints:
                continue
            seen_mountpoints.add(mountpoint)

            try:
                st = self._statvfs_fn(mountpoint)
            except OSError:
                continue

            frsize = st.f_frsize or st.f_bsize
            total_bytes = max(0, int(st.f_blocks) * int(frsize))
            free_bytes = max(0, int(st.f_bfree) * int(frsize))
            avail_bytes = max(0, int(st.f_bavail) * int(frsize))
            used_bytes = max(0, total_bytes - free_bytes)
            used_pct = round(min(100.0, (used_bytes / total_bytes) * 100.0), 2) if total_bytes > 0 else 0.0

            mounts.append(
                MountUsageInfo(
                    mountpoint=mountpoint,
                    device=device,
                    fstype=fstype,
                    total_bytes=total_bytes,
                    used_bytes=used_bytes,
                    available_bytes=avail_bytes,
                    used_percent=used_pct,
                )
            )

        return mounts, FeatureCapability(
            feature="mounts",
            availability="available" if mounts else "not_detected",
            reason=None if mounts else "No readable persistent filesystem mounts found",
            source=str(self._mounts_path),
        )

    async def _collect_nvme_smart(self) -> tuple[list[NvmeDriveInfo], FeatureCapability]:
        res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.UDisks2",
            object_path="/org/freedesktop/UDisks2",
            interface="org.freedesktop.DBus.ObjectManager",
            member="GetManagedObjects",
        )
        if not res.ok or not isinstance(res.value, dict):
            return (
                [],
                FeatureCapability(
                    feature="nvme_smart",
                    availability=res.availability if not res.ok else "unknown",
                    reason=res.error_message or "UDisks2 GetManagedObjects returned unexpected payload",
                    source="org.freedesktop.UDisks2",
                ),
            )

        drives: list[NvmeDriveInfo] = []
        smart_failures: list[str] = []

        for obj_path in sorted(res.value.keys()):
            ifaces = res.value[obj_path]
            if not isinstance(ifaces, dict):
                continue
            nvme_ctrl = ifaces.get("org.freedesktop.UDisks2.NVMe.Controller")
            if not isinstance(nvme_ctrl, dict):
                continue

            drive_props = ifaces.get("org.freedesktop.UDisks2.Drive")
            drive_dict = drive_props if isinstance(drive_props, dict) else {}

            smart_res = await self._dbus.call(
                bus="system",
                service="org.freedesktop.UDisks2",
                object_path=str(obj_path),
                interface="org.freedesktop.UDisks2.NVMe.Controller",
                member="SmartGetAttributes",
                signature="a{sv}",
                body=[{}],
            )

            attrs = smart_res.value if (smart_res.ok and isinstance(smart_res.value, dict)) else {}
            if not smart_res.ok:
                smart_failures.append(smart_res.error_message or smart_res.availability)

            crit_raw = nvme_ctrl.get("SmartCriticalWarning")
            critical_warnings = [str(w) for w in crit_raw if str(w)] if isinstance(crit_raw, list) else []

            temp_c = _kelvin_to_c(nvme_ctrl.get("SmartTemperature"))
            warning_temp_c = _kelvin_to_c(attrs.get("wctemp"))
            avail_spare = _parse_int(attrs.get("avail_spare"))
            if avail_spare is not None and not (0 <= avail_spare <= 100):
                avail_spare = None
            spare_thresh = _parse_int(attrs.get("spare_thresh"))
            if spare_thresh is not None and not (0 <= spare_thresh <= 100):
                spare_thresh = None
            percent_used = _parse_int(attrs.get("percent_used"))
            if percent_used is not None and not (0 <= percent_used <= 255):
                percent_used = None
            media_errors = _parse_int(attrs.get("media_errors"))
            if media_errors is not None and media_errors < 0:
                media_errors = None
            err_log = _parse_int(attrs.get("num_err_log_entries"))
            if err_log is not None and err_log < 0:
                err_log = None
            poh = _parse_int(nvme_ctrl.get("SmartPowerOnHours"))
            if poh is not None and poh < 0:
                poh = None
            cycles = _parse_int(attrs.get("power_cycles"))
            if cycles is not None and cycles < 0:
                cycles = None
            unsafe = _parse_int(attrs.get("unsafe_shutdowns"))
            if unsafe is not None and unsafe < 0:
                unsafe = None
            read_bytes = _parse_int(attrs.get("total_data_read"))
            if read_bytes is not None and read_bytes < 0:
                read_bytes = None
            written_bytes = _parse_int(attrs.get("total_data_written"))
            if written_bytes is not None and written_bytes < 0:
                written_bytes = None
            updated = _parse_int(nvme_ctrl.get("SmartUpdated"))
            if updated is not None and updated < 0:
                updated = None

            selftest_raw = nvme_ctrl.get("SmartSelftestStatus")
            selftest_status = str(selftest_raw) if selftest_raw else None

            smart = NvmeSmartAttributes(
                temperature_c=temp_c,
                warning_temp_c=warning_temp_c,
                critical_warnings=critical_warnings,
                available_spare_percent=avail_spare,
                spare_threshold_percent=spare_thresh,
                percent_used=percent_used,
                media_errors=media_errors,
                num_err_log_entries=err_log,
                power_on_hours=poh,
                power_cycles=cycles,
                unsafe_shutdowns=unsafe,
                total_data_read_bytes=read_bytes,
                total_data_written_bytes=written_bytes,
                selftest_status=selftest_status,
                smart_updated_epoch=updated,
            )
            has_smart = smart_res.ok or any(
                v is not None for v in (temp_c, avail_spare, percent_used, media_errors, poh)
            )
            health = assess_nvme_health(smart, has_smart_data=has_smart)

            model_raw = drive_dict.get("Model")
            size_raw = _parse_int(drive_dict.get("Size"))
            state_raw = nvme_ctrl.get("State")
            drives.append(
                NvmeDriveInfo(
                    drive_path=str(obj_path),
                    model=str(model_raw).strip() if model_raw else None,
                    size_bytes=size_raw if size_raw is not None and size_raw >= 0 else None,
                    controller_state=str(state_raw) if state_raw else None,
                    smart=smart,
                    health=health,
                )
            )

        if not drives:
            return (
                [],
                FeatureCapability(
                    feature="nvme_smart",
                    availability="not_detected",
                    reason="No UDisks2 NVMe controller objects detected",
                    source="org.freedesktop.UDisks2.NVMe.Controller",
                ),
            )

        if smart_failures and len(smart_failures) == len(drives):
            return (
                drives,
                FeatureCapability(
                    feature="nvme_smart",
                    availability="temporarily_unavailable",
                    reason=f"SmartGetAttributes failed: {smart_failures[0]}",
                    source="org.freedesktop.UDisks2.NVMe.Controller.SmartGetAttributes",
                ),
            )

        return (
            drives,
            FeatureCapability(
                feature="nvme_smart",
                availability="available",
                source="org.freedesktop.UDisks2.NVMe.Controller.SmartGetAttributes",
            ),
        )

    async def _collect_snapper(
        self,
    ) -> tuple[SnapperStatusInfo, FeatureCapability, FeatureCapability]:
        cfg_res = await self._dbus.call(
            bus="system",
            service="org.opensuse.Snapper",
            object_path="/org/opensuse/Snapper",
            interface="org.opensuse.Snapper",
            member="ListConfigs",
        )
        if not cfg_res.ok:
            status = SnapperStatusInfo(
                configs_availability=cfg_res.availability,
                snapshots_availability=cfg_res.availability,
                snapshots_reason=cfg_res.error_message,
            )
            cfg_feat = FeatureCapability(
                feature="snapper_configs",
                availability=cfg_res.availability,
                reason=cfg_res.error_message,
                source="org.opensuse.Snapper.ListConfigs",
            )
            snap_feat = FeatureCapability(
                feature="snapper_snapshots",
                availability=cfg_res.availability,
                reason=cfg_res.error_message,
                source="org.opensuse.Snapper.ListSnapshots",
            )
            return status, cfg_feat, snap_feat

        raw_configs = cfg_res.value if isinstance(cfg_res.value, list) else []
        configs: list[SnapperConfigInfo] = []
        for item in raw_configs:
            if not isinstance(item, (list, tuple)) or len(item) < 2:
                continue
            cfg_name = str(item[0])
            subvol = str(item[1])
            attrs = item[2] if len(item) >= 3 and isinstance(item[2], dict) else {}
            fstype = str(attrs["FSTYPE"]) if attrs.get("FSTYPE") else None
            configs.append(SnapperConfigInfo(config_name=cfg_name, subvolume=subvol, fstype=fstype))

        snapshot_counts: dict[str, int | None] = {}
        snapshots_avail: FeatureAvailability = "available" if configs else "not_detected"
        snapshots_reason: str | None = None if configs else "No Snapper configurations defined"

        for cfg in configs:
            snap_res = await self._dbus.call(
                bus="system",
                service="org.opensuse.Snapper",
                object_path="/org/opensuse/Snapper",
                interface="org.opensuse.Snapper",
                member="ListSnapshots",
                signature="s",
                body=[cfg.config_name],
            )
            if snap_res.ok and isinstance(snap_res.value, list):
                snapshot_counts[cfg.config_name] = len(snap_res.value)
            else:
                # Never fabricate 0 snapshots when access is permission-limited or denied.
                snapshot_counts[cfg.config_name] = None
                snapshots_avail = snap_res.availability if not snap_res.ok else "unknown"
                snapshots_reason = snap_res.error_message or (
                    f"Unable to list snapshots for config {cfg.config_name!r}"
                )

        status = SnapperStatusInfo(
            configs_availability="available",
            snapshots_availability=snapshots_avail,
            snapshots_reason=snapshots_reason,
            configs=configs,
            snapshot_counts=snapshot_counts,
        )
        cfg_feat = FeatureCapability(
            feature="snapper_configs",
            availability="available",
            source="org.opensuse.Snapper.ListConfigs",
        )
        snap_feat = FeatureCapability(
            feature="snapper_snapshots",
            availability=snapshots_avail,
            reason=snapshots_reason,
            source="org.opensuse.Snapper.ListSnapshots",
            missing_permissions=(
                ["org.opensuse.Snapper.ListSnapshots"] if snapshots_avail == "permission_limited" else []
            ),
        )
        return status, cfg_feat, snap_feat
