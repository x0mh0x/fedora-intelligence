"""Unit tests for M1-C1 StorageCollector: mounts, UDisks2 NVMe SMART, health precision, Snapper."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from fedora_intelligence.common.models_m1c import NvmeSmartAttributes
from fedora_intelligence.daemon.collectors.dbus_client import (
    DbusBusKind,
    DbusCallResult,
    ReadOnlyDbusClient,
)
from fedora_intelligence.daemon.collectors.storage_collector import (
    StorageCollector,
    assess_nvme_health,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@dataclass
class _FakeStatVfs:
    f_bsize: int = 4096
    f_frsize: int = 4096
    f_blocks: int = 1000
    f_bfree: int = 400
    f_bavail: int = 350


def _build_storage_fixture(root: Path) -> tuple[Path, Path]:
    sys_block = root / "sys_block"
    _write(sys_block / "nvme0n1" / "size", "1953525168\n")
    _write(sys_block / "nvme0n1" / "queue" / "rotational", "0\n")
    _write(sys_block / "nvme0n1" / "removable", "0\n")
    _write(sys_block / "nvme0n1" / "device" / "model", "Samsung SSD 990 PRO 1TB\n")

    _write(sys_block / "dm-0" / "size", "1949000000\n")
    _write(sys_block / "dm-0" / "queue" / "rotational", "0\n")
    _write(sys_block / "zram0" / "size", "16777216\n")
    # loop0 must be skipped
    _write(sys_block / "loop0" / "size", "1024\n")

    mounts = root / "mounts"
    _write(
        mounts,
        "\n".join(
            [
                "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0",
                "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0",
                "/dev/mapper/luks-root / btrfs rw,relatime,subvol=/root 0 0",
                "/dev/mapper/luks-root /home btrfs rw,relatime,subvol=/home 0 0",
                "/dev/nvme0n1p2 /boot ext4 rw,relatime 0 0",
                "/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0",
                "gvfsd-fuse /run/user/1000/gvfs fuse.gvfsd-fuse rw 0 0",
            ]
        )
        + "\n",
    )
    return sys_block, mounts


@pytest.mark.asyncio
async def test_storage_collector_udisks2_nvme_and_snapper_permission_limited(tmp_path: Path) -> None:
    sys_block, mounts_path = _build_storage_fixture(tmp_path)
    recorded_members: list[str] = []
    drive_path = "/org/freedesktop/UDisks2/drives/Samsung_SSD_990_PRO_1TB_S73VNJ0W123456"

    async def _fake_transport(
        _bus: DbusBusKind,
        service: str,
        object_path: str,
        _iface: str,
        member: str,
        _sig: str,
        _body: list[Any],
        _timeout: float,
    ) -> DbusCallResult:
        recorded_members.append(member)
        if service == "org.freedesktop.UDisks2" and member == "GetManagedObjects":
            return DbusCallResult(
                ok=True,
                value={
                    drive_path: {
                        "org.freedesktop.UDisks2.Drive": {
                            "Model": "Samsung SSD 990 PRO 1TB",
                            "Size": 1000204886016,
                        },
                        "org.freedesktop.UDisks2.NVMe.Controller": {
                            "State": "live",
                            "SmartTemperature": 313,  # 39.85 °C
                            "SmartPowerOnHours": 412,
                            "SmartCriticalWarning": [],
                            "SmartSelftestStatus": "success",
                            "SmartUpdated": 1796800000,
                        },
                    }
                },
            )
        if (
            service == "org.freedesktop.UDisks2"
            and object_path == drive_path
            and member == "SmartGetAttributes"
        ):
            return DbusCallResult(
                ok=True,
                value={
                    "avail_spare": 100,
                    "spare_thresh": 10,
                    "percent_used": 0,
                    "media_errors": 0,
                    "num_err_log_entries": 0,
                    "power_cycles": 310,
                    "unsafe_shutdowns": 8,
                    "total_data_read": 5_000_000_000_000,
                    "total_data_written": 3_500_000_000_000,
                    "wctemp": 355,  # 81.85 °C
                },
            )
        if service == "org.opensuse.Snapper" and member == "ListConfigs":
            return DbusCallResult(ok=True, value=[("root", "/", {"FSTYPE": "btrfs"})])
        if service == "org.opensuse.Snapper" and member == "ListSnapshots":
            return DbusCallResult(
                ok=False,
                availability="permission_limited",
                error_name="org.freedesktop.DBus.Error.Failed",
                error_message="error.no_permissions",
            )
        return DbusCallResult(ok=False, availability="unsupported")

    def _fake_statvfs(path: str) -> os.statvfs_result:
        assert path in {"/", "/home", "/boot", "/boot/efi"}
        return _FakeStatVfs()  # type: ignore[return-value]

    collector = StorageCollector(
        dbus_client=ReadOnlyDbusClient(transport_fn=_fake_transport),
        sys_block_root=sys_block,
        mounts_path=mounts_path,
        statvfs_fn=_fake_statvfs,
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"

    # Block devices: loop0 excluded; nvme0n1 present
    names = [d.name for d in snap.block_devices]
    assert "nvme0n1" in names
    assert "loop0" not in names
    nvme_blk = next(d for d in snap.block_devices if d.name == "nvme0n1")
    assert nvme_blk.transport == "nvme"
    assert nvme_blk.rotational is False
    assert nvme_blk.model == "Samsung SSD 990 PRO 1TB"

    # Mounts: pseudo-filesystems filtered; real mounts measured
    mountpoints = [m.mountpoint for m in snap.mounts]
    assert mountpoints == ["/", "/home", "/boot", "/boot/efi"]
    assert snap.mounts[0].used_percent == 60.0
    assert snap.mounts[0].total_bytes == 4_096_000

    # NVMe SMART via UDisks2
    assert len(snap.nvme_drives) == 1
    drive = snap.nvme_drives[0]
    assert drive.smart.temperature_c == 39.85
    assert drive.smart.warning_temp_c == 81.85
    assert drive.smart.available_spare_percent == 100
    assert drive.smart.percent_used == 0
    assert drive.smart.media_errors == 0
    assert drive.health.classification == "healthy"

    # Snapper: configs available, snapshots explicitly permission_limited with None count (NEVER 0!)
    assert snap.snapper is not None
    assert snap.snapper.configs_availability == "available"
    assert snap.snapper.snapshots_availability == "permission_limited"
    assert snap.snapper.snapshot_counts["root"] is None
    assert snap.features["snapper_snapshots"].availability == "permission_limited"
    assert snap.features["btrfs_chunk_detail"].availability == "permission_limited"

    # Strictly read-only D-Bus members invoked
    assert set(recorded_members) <= {
        "GetManagedObjects",
        "SmartGetAttributes",
        "ListConfigs",
        "ListSnapshots",
    }


def test_nvme_health_historical_media_errors_not_automatically_critical() -> None:
    """Mandatory refinement #3: nonzero historical media_errors alone MUST NOT trigger critical."""
    smart = NvmeSmartAttributes(
        temperature_c=41.0,
        warning_temp_c=81.85,
        critical_warnings=[],
        available_spare_percent=100,
        spare_threshold_percent=10,
        percent_used=3,
        media_errors=4,
        num_err_log_entries=2,
        power_on_hours=1200,
    )
    assessment = assess_nvme_health(smart, has_smart_data=True)
    assert assessment.classification == "attention"
    assert assessment.classification != "critical"
    assert assessment.historical_media_errors_present is True
    assert assessment.active_critical_warnings is False
    assert smart.media_errors == 4  # Raw counter preserved


def test_nvme_health_critical_warning_and_wear_thresholds() -> None:
    # Active critical warning -> critical
    crit = assess_nvme_health(
        NvmeSmartAttributes(critical_warnings=["spare"], available_spare_percent=100, percent_used=1),
        has_smart_data=True,
    )
    assert crit.classification == "critical"
    assert crit.active_critical_warnings is True

    # Spare at/below threshold -> critical
    low_spare = assess_nvme_health(
        NvmeSmartAttributes(available_spare_percent=10, spare_threshold_percent=10, percent_used=20),
        has_smart_data=True,
    )
    assert low_spare.classification == "critical"
    assert low_spare.spare_below_threshold is True

    # High wear 85% -> warning; 95% -> critical
    warn_wear = assess_nvme_health(
        NvmeSmartAttributes(available_spare_percent=90, spare_threshold_percent=10, percent_used=85),
        has_smart_data=True,
    )
    assert warn_wear.classification == "warning"
    assert warn_wear.high_wear is True

    crit_wear = assess_nvme_health(
        NvmeSmartAttributes(available_spare_percent=90, spare_threshold_percent=10, percent_used=95),
        has_smart_data=True,
    )
    assert crit_wear.classification == "critical"

    # Elevated temperature -> warning
    hot = assess_nvme_health(
        NvmeSmartAttributes(temperature_c=83.0, warning_temp_c=81.85, percent_used=5),
        has_smart_data=True,
    )
    assert hot.classification == "warning"
    assert hot.elevated_temperature is True

    # Missing SMART data -> unknown
    unk = assess_nvme_health(NvmeSmartAttributes(), has_smart_data=False)
    assert unk.classification == "unknown"


@pytest.mark.asyncio
async def test_storage_collector_degrades_when_udisks2_unavailable(tmp_path: Path) -> None:
    sys_block, mounts_path = _build_storage_fixture(tmp_path)

    async def _down(*_args: Any) -> DbusCallResult:
        return DbusCallResult(
            ok=False,
            availability="temporarily_unavailable",
            error_name="org.freedesktop.DBus.Error.ServiceUnknown",
            error_message="UDisks2 not running",
        )

    collector = StorageCollector(
        dbus_client=ReadOnlyDbusClient(transport_fn=_down),
        sys_block_root=sys_block,
        mounts_path=mounts_path,
        statvfs_fn=lambda _p: _FakeStatVfs(),  # type: ignore[arg-type,return-value]
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "degraded"
    assert snap.nvme_drives == []
    assert snap.features["nvme_smart"].availability == "temporarily_unavailable"
    assert len(snap.mounts) == 4
