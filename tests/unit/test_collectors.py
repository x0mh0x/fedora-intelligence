"""Tests for M1-B read-only collectors, capability reporting, and graceful degradation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fedora_intelligence.common.config import JournalScope
from fedora_intelligence.daemon.collectors import (
    HostMetricsCollector,
    JournalProbeCollector,
    SystemdProbeCollector,
)


def _write_fake_proc(proc: Path, *, include_psi: bool = True, cpu_busy: int = 100) -> None:
    proc.mkdir(parents=True, exist_ok=True)
    (proc / "uptime").write_text("1234.56 4000.00\n", encoding="utf-8")
    (proc / "loadavg").write_text("0.42 0.35 0.28 1/300 9999\n", encoding="utf-8")
    (proc / "stat").write_text(f"cpu  {cpu_busy} 0 50 850 0 0 0 0 0 0\n", encoding="utf-8")
    (proc / "meminfo").write_text(
        "MemTotal:       16000000 kB\n"
        "MemAvailable:   10000000 kB\n"
        "SwapTotal:       8000000 kB\n"
        "SwapFree:        7500000 kB\n",
        encoding="utf-8",
    )
    if include_psi:
        pressure = proc / "pressure"
        pressure.mkdir(exist_ok=True)
        (pressure / "cpu").write_text(
            "some avg10=1.25 avg60=0.80 avg300=0.50 total=100\n", encoding="utf-8"
        )
        (pressure / "memory").write_text(
            "some avg10=0.10 avg60=0.05 avg300=0.01 total=10\n", encoding="utf-8"
        )
        (pressure / "io").write_text(
            "some avg10=0.55 avg60=0.20 avg300=0.10 total=20\n", encoding="utf-8"
        )


@pytest.mark.asyncio
async def test_host_metrics_collector_full_and_delta(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Fedora Linux 45 (Workstation Edition)"\n', encoding="utf-8")
    _write_fake_proc(proc, include_psi=True, cpu_busy=100)

    collector = HostMetricsCollector(proc_root=proc, os_release_path=os_rel)
    snap1, cap1 = await collector.collect()
    assert snap1 is not None
    assert cap1.status == "available"
    assert snap1.cpu_usage_percent is None  # First sample does not fabricate CPU%
    assert snap1.os_pretty_name == "Fedora Linux 45 (Workstation Edition)"
    assert snap1.mem_used_percent == 37.5
    assert snap1.psi_cpu_some_avg10 == 1.25

    _write_fake_proc(proc, include_psi=True, cpu_busy=200)
    snap2, cap2 = await collector.collect()
    assert snap2 is not None
    assert cap2.status == "available"
    assert snap2.cpu_usage_percent is not None
    assert 0.0 < snap2.cpu_usage_percent <= 100.0


@pytest.mark.asyncio
async def test_host_metrics_collector_degrades_without_psi(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    os_rel = tmp_path / "os-release"
    os_rel.write_text('PRETTY_NAME="Fedora Linux 45"\n', encoding="utf-8")
    _write_fake_proc(proc, include_psi=False)

    collector = HostMetricsCollector(proc_root=proc, os_release_path=os_rel)
    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "degraded"
    assert "psi" in cap.unavailable_features
    assert snap.psi_cpu_some_avg10 is None


@pytest.mark.asyncio
async def test_host_metrics_collector_unavailable_on_missing_proc(tmp_path: Path) -> None:
    collector = HostMetricsCollector(
        proc_root=tmp_path / "nonexistent-proc",
        os_release_path=tmp_path / "nonexistent-os-release",
    )
    snap, cap = await collector.collect()
    assert snap is None
    assert cap.status == "unavailable"


@pytest.mark.asyncio
async def test_journal_probe_auto_available_degraded_and_unavailable() -> None:
    def _ok(_scope: JournalScope, threshold: int) -> dict[str, Any]:
        return {
            "sd_journal_available": True,
            "system_journal_readable": True,
            "user_journal_readable": True,
            "system_entries_sampled": 3,
            "user_entries_sampled": 3,
            "effective_uid": 1000,
            "effective_groups": ["husain", "systemd-journal"],
            "boot_id": "abc123",
            "data_threshold_bytes": threshold,
            "data_threshold_enforced": True,
        }

    c_ok = JournalProbeCollector(journal_scope="auto", probe_fn=_ok)
    snap, cap = await c_ok.collect()
    assert snap is not None
    assert cap.status == "available"
    assert snap.system_journal_readable is True
    assert snap.system_journal_policy_disabled is False
    assert snap.data_threshold_bytes == 256

    # Non-privileged user under auto: degrades gracefully and recommends systemd-journal (never wheel)
    def _deg(_scope: JournalScope, threshold: int) -> dict[str, Any]:
        return {
            "sd_journal_available": True,
            "system_journal_readable": False,
            "user_journal_readable": True,
            "system_entries_sampled": 0,
            "user_entries_sampled": 3,
            "effective_uid": 1001,
            "effective_groups": ["guest"],
            "boot_id": "abc123",
            "data_threshold_bytes": threshold,
            "data_threshold_enforced": True,
        }

    c_deg = JournalProbeCollector(journal_scope="auto", probe_fn=_deg)
    snap_d, cap_d = await c_deg.collect()
    assert snap_d is not None
    assert cap_d.status == "degraded"
    assert cap_d.missing_permissions == ["systemd-journal"]
    assert "wheel" not in (cap_d.reason or "").lower()
    assert "system_journal" in cap_d.unavailable_features
    assert "user_journal" in cap_d.available_features

    # Missing python3-systemd
    def _unavail(_scope: JournalScope, _threshold: int) -> dict[str, Any]:
        return {
            "sd_journal_available": False,
            "system_journal_readable": False,
            "user_journal_readable": False,
            "system_entries_sampled": 0,
            "user_entries_sampled": 0,
            "effective_uid": 1000,
            "effective_groups": ["husain"],
            "boot_id": None,
            "data_threshold_bytes": None,
            "data_threshold_enforced": False,
        }

    c_unavail = JournalProbeCollector(journal_scope="auto", probe_fn=_unavail)
    snap_u, cap_u = await c_unavail.collect()
    assert snap_u is not None
    assert cap_u.status == "unavailable"


@pytest.mark.asyncio
async def test_journal_probe_handles_probe_exception_and_recovers() -> None:
    calls = 0

    def flaky(_scope: JournalScope, threshold: int) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise PermissionError("transient access denied")
        return {
            "sd_journal_available": True,
            "system_journal_readable": False,
            "user_journal_readable": True,
            "system_entries_sampled": 0,
            "user_entries_sampled": 2,
            "effective_uid": 1000,
            "effective_groups": ["husain"],
            "boot_id": "boot-1",
            "data_threshold_bytes": threshold,
            "data_threshold_enforced": True,
        }

    collector = JournalProbeCollector(journal_scope="user_only", probe_fn=flaky)
    snap1, cap1 = await collector.collect()
    assert snap1 is None
    assert cap1.status == "unavailable"
    assert "transient access denied" in (cap1.reason or "")

    # Transient failure must NOT be cached; immediate retry recovers cleanly.
    snap2, cap2 = await collector.collect()
    assert snap2 is not None
    assert cap2.status == "available"
    assert calls == 2


@pytest.mark.asyncio
async def test_systemd_probe_gracefully_handles_unreachable_buses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/sys.sock")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/user.sock")

    collector = SystemdProbeCollector()
    snap, cap = await collector.collect()
    assert snap is not None
    assert snap.system_bus_reachable is False
    assert snap.user_bus_reachable is False
    assert cap.status == "unavailable"
