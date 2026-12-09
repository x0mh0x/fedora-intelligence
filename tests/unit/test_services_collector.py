"""Unit tests for M1-C2 ServicesCollector: system/user managers, failed units, cgroup, attribution."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fedora_intelligence.daemon.collectors.dbus_client import (
    DbusBusKind,
    DbusCallResult,
    ReadOnlyDbusClient,
)
from fedora_intelligence.daemon.collectors.services_collector import ServicesCollector
from fedora_intelligence.daemon.scheduler import CollectorScheduler


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_proc_and_cgroup_fixture(root: Path) -> tuple[Path, Path]:
    proc = root / "proc"
    # Current user PID 26689 (hermes-gateway.service)
    _write(proc / "26689" / "comm", "hermes\n")
    _write(proc / "26689" / "status", "Name:\thermes\nUid:\t1000\t1000\t1000\t1000\n")

    # Root PID 901 (NetworkManager.service)
    _write(proc / "901" / "comm", "NetworkManager\n")
    _write(proc / "901" / "status", "Name:\tNetworkManager\nUid:\t0\t0\t0\t0\n")

    cgroup = root / "cgroup"
    _write(cgroup / "system.slice" / "NetworkManager.service" / "memory.current", "24576000\n")
    return proc, cgroup


def _make_systemd_transport(
    recorded: list[tuple[str, str, str]],
    *,
    system_down: bool = False,
    user_down: bool = False,
) -> Any:
    u64_max = (1 << 64) - 1

    async def _transport(
        bus: DbusBusKind,
        _service: str,
        object_path: str,
        _iface: str,
        member: str,
        _sig: str,
        body: list[Any],
        _timeout: float,
    ) -> DbusCallResult:
        recorded.append((bus, object_path, member))
        if bus == "system" and system_down:
            return DbusCallResult(
                ok=False, availability="temporarily_unavailable", error_message="system bus down"
            )
        if bus == "session" and user_down:
            return DbusCallResult(
                ok=False, availability="temporarily_unavailable", error_message="session bus down"
            )

        if bus == "system":
            if member == "ListUnits":
                return DbusCallResult(
                    ok=True,
                    value=[
                        [
                            "NetworkManager.service",
                            "Network Manager",
                            "loaded",
                            "active",
                            "running",
                            "",
                            "/org/freedesktop/systemd1/unit/NetworkManager_2eservice",
                            0,
                            "",
                            "/",
                        ],
                        [
                            "broken-demo.service",
                            "Simulated Failed Unit",
                            "loaded",
                            "failed",
                            "failed",
                            "",
                            "/org/freedesktop/systemd1/unit/broken_2ddemo_2eservice",
                            0,
                            "",
                            "/",
                        ],
                        [
                            "multi-user.target",
                            "Multi-User System",
                            "loaded",
                            "active",
                            "active",
                            "",
                            "/org/freedesktop/systemd1/unit/multi_2duser_2etarget",
                            0,
                            "",
                            "/",
                        ],
                        [
                            "unused.service",
                            "Unused Service",
                            "loaded",
                            "inactive",
                            "dead",
                            "",
                            "/org/freedesktop/systemd1/unit/unused_2eservice",
                            0,
                            "",
                            "/",
                        ],
                    ],
                )
            if member == "Get" and body == ["org.freedesktop.systemd1.Manager", "SystemState"]:
                return DbusCallResult(ok=True, value="degraded")
            if (
                member == "GetAll"
                and object_path == "/org/freedesktop/systemd1/unit/NetworkManager_2eservice"
            ):
                if body == ["org.freedesktop.systemd1.Unit"]:
                    return DbusCallResult(
                        ok=True, value={"FragmentPath": "/usr/lib/systemd/system/NetworkManager.service"}
                    )
                return DbusCallResult(
                    ok=True,
                    value={
                        "MainPID": 901,
                        "MemoryCurrent": u64_max,  # Unset -> falls back to cgroup memory.current
                        "CPUUsageNSec": 123456789,
                        "ControlGroup": "/system.slice/NetworkManager.service",
                    },
                )
            if member == "GetAll" and object_path == "/org/freedesktop/systemd1/unit/broken_2ddemo_2eservice":
                if body == ["org.freedesktop.systemd1.Unit"]:
                    return DbusCallResult(
                        ok=True, value={"FragmentPath": "/etc/systemd/system/broken-demo.service"}
                    )
                return DbusCallResult(
                    ok=True,
                    value={
                        "MainPID": 0,
                        "MemoryCurrent": u64_max,
                        "CPUUsageNSec": u64_max,
                        "ControlGroup": "",
                    },
                )

        if bus == "session":
            if member == "ListUnits":
                return DbusCallResult(
                    ok=True,
                    value=[
                        [
                            "hermes-gateway.service",
                            "Hermes Agent Gateway",
                            "loaded",
                            "active",
                            "running",
                            "",
                            "/org/freedesktop/systemd1/unit/hermes_2dgateway_2eservice",
                            0,
                            "",
                            "/",
                        ],
                        [
                            "fi-daemon.service",
                            "Fedora Intelligence Daemon",
                            "loaded",
                            "active",
                            "running",
                            "",
                            "/org/freedesktop/systemd1/unit/fi_2ddaemon_2eservice",
                            0,
                            "",
                            "/",
                        ],
                    ],
                )
            if member == "Get" and body == ["org.freedesktop.systemd1.Manager", "SystemState"]:
                return DbusCallResult(ok=True, value="running")
            if (
                member == "GetAll"
                and object_path == "/org/freedesktop/systemd1/unit/hermes_2dgateway_2eservice"
            ):
                if body == ["org.freedesktop.systemd1.Unit"]:
                    return DbusCallResult(
                        ok=True,
                        value={"FragmentPath": "/home/husain/.config/systemd/user/hermes-gateway.service"},
                    )
                return DbusCallResult(
                    ok=True,
                    value={
                        "MainPID": 26689,
                        "MemoryCurrent": 429850624,
                        "CPUUsageNSec": 117377230000,
                        "ControlGroup": (
                            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
                            "hermes-gateway.service"
                        ),
                    },
                )
            if member == "GetAll" and object_path == "/org/freedesktop/systemd1/unit/fi_2ddaemon_2eservice":
                if body == ["org.freedesktop.systemd1.Unit"]:
                    return DbusCallResult(
                        ok=True,
                        value={"FragmentPath": "/home/husain/.config/systemd/user/fi-daemon.service"},
                    )
                return DbusCallResult(
                    ok=True,
                    value={
                        "MainPID": 27684,
                        "MemoryCurrent": 26000000,
                        "CPUUsageNSec": 500000000,
                        "ControlGroup": (
                            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
                            "fi-daemon.service"
                        ),
                    },
                )

        return DbusCallResult(ok=False, availability="unsupported")

    return _transport


@pytest.mark.asyncio
async def test_services_collector_system_user_failed_and_cgroup_attribution(tmp_path: Path) -> None:
    proc_root, cgroup_root = _build_proc_and_cgroup_fixture(tmp_path)
    recorded: list[tuple[str, str, str]] = []
    client = ReadOnlyDbusClient(transport_fn=_make_systemd_transport(recorded))

    collector = ServicesCollector(
        dbus_client=client,
        proc_root=proc_root,
        cgroup_root=cgroup_root,
        current_uid=1000,
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"

    # System manager summary
    sys_m = snap.system_manager
    assert sys_m.scope == "system"
    assert sys_m.manager_state == "degraded"
    assert sys_m.loaded_count == 4
    assert sys_m.active_count == 2
    assert sys_m.running_count == 1
    assert sys_m.failed_count == 1
    assert sys_m.inactive_count == 1
    assert sys_m.service_count == 3
    assert [u.name for u in sys_m.failed_units] == ["broken-demo.service"]

    # Root-owned NetworkManager -> cgroup memory fallback works & attribution marked permission_limited
    nm_detail = next(u for u in sys_m.detailed_services if u.name == "NetworkManager.service")
    assert nm_detail.fragment_path == "/usr/lib/systemd/system/NetworkManager.service"
    assert nm_detail.process is not None
    assert nm_detail.process.pid == 901
    assert nm_detail.process.owner_uid == 0
    assert nm_detail.process.attribution_availability == "permission_limited"
    assert nm_detail.process.memory_current_bytes == 24576000  # Fallback from cgroup v2 memory.current

    # Failed unit UINT64_MAX normalized cleanly to None
    broken_detail = next(u for u in sys_m.detailed_services if u.name == "broken-demo.service")
    assert broken_detail.process is not None
    assert broken_detail.process.pid is None
    assert broken_detail.process.memory_current_bytes is None
    assert broken_detail.process.cpu_usage_nsec is None

    # User manager summary (current user only)
    usr_m = snap.user_manager
    assert usr_m.scope == "user"
    assert usr_m.manager_state == "running"
    assert usr_m.failed_count == 0
    assert usr_m.running_count == 2

    hermes_detail = next(u for u in usr_m.detailed_services if u.name == "hermes-gateway.service")
    assert hermes_detail.process is not None
    assert hermes_detail.process.pid == 26689
    assert hermes_detail.process.process_name == "hermes"
    assert hermes_detail.process.owner_uid == 1000
    assert hermes_detail.process.attribution_availability == "available"
    assert hermes_detail.process.memory_current_bytes == 429850624

    # Strictly read-only D-Bus members invoked
    members = {m for _, _, m in recorded}
    assert members <= {"ListUnits", "Get", "GetAll"}


@pytest.mark.asyncio
async def test_services_collector_partial_and_total_outage_and_scheduler(tmp_path: Path) -> None:
    proc_root, cgroup_root = _build_proc_and_cgroup_fixture(tmp_path)

    # Partial outage: system bus down, user bus up -> degraded
    partial_client = ReadOnlyDbusClient(transport_fn=_make_systemd_transport([], system_down=True))
    partial_col = ServicesCollector(
        dbus_client=partial_client,
        proc_root=proc_root,
        cgroup_root=cgroup_root,
        current_uid=1000,
    )
    scheduler = CollectorScheduler()
    scheduler.register(partial_col, interval_seconds=30.0)
    obs = await scheduler.collect_one("services")
    assert obs.snapshot is not None
    assert obs.capability.status == "degraded"
    assert obs.snapshot.system_manager.availability == "temporarily_unavailable"
    assert obs.snapshot.user_manager.availability == "available"

    # Total outage: both down -> unavailable
    down_client = ReadOnlyDbusClient(
        transport_fn=_make_systemd_transport([], system_down=True, user_down=True)
    )
    down_col = ServicesCollector(dbus_client=down_client, proc_root=proc_root, cgroup_root=cgroup_root)
    snap, cap = await down_col.collect()
    assert snap is None
    assert cap.status == "unavailable"
