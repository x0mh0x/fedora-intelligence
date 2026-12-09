"""M1-H1 positive, adversarial, and regression tests for strict gvfsd-wsdd classification.

Covers all security and behavioral requirements:
- Multi-factor identity verification (UID, systemd unit, system Python exe, wsdd cmdline,
  parent /usr/libexec/gvfsd-wsdd exe/UID/unit, comm consistency, post-read race checks).
- Kernel ephemeral port range validation from ip_local_port_range (fail-closed on missing/malformed).
- Separate non-wildcard discovery policy for UDP/UDP6 port 3702 (wildcard 3702 rejected).
- Adversarial spoofing tests (PR_SET_NAME comm spoof, umbrella gvfs-daemon.service member,
  wrong exe, wrong parent, wrong cmdline, wrong UID, TCP, out-of-range port, missing /proc,
  PermissionError, PID disappearance, mid-inspection identity inconsistency).
- Regression parity across NetworkCollector, SecurityCollector, HealthEngine, and Hermes 9120.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

import fedora_intelligence.daemon.collectors.socket_inventory as socket_inventory
from fedora_intelligence.common.models_m1c2 import FirewallSummary, FirewallZoneInfo
from fedora_intelligence.daemon.collectors.dbus_client import (
    DbusBusKind,
    DbusCallResult,
    ReadOnlyDbusClient,
)
from fedora_intelligence.daemon.collectors.network_collector import NetworkCollector
from fedora_intelligence.daemon.collectors.security_collector import SecurityCollector
from fedora_intelligence.daemon.collectors.socket_inventory import (
    collect_listening_sockets,
    inspect_process_identity,
    read_ephemeral_port_range,
)
from fedora_intelligence.daemon.intelligence.health_engine import HealthEngine
from fedora_intelligence.daemon.intelligence.normalizer import normalize_network


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def _make_proc_stat(pid: int, comm: str, ppid: int, starttime: int = 12345) -> str:
    # /proc/<pid>/stat: pid (comm) state ppid [17 fields] starttime ...
    fields = ["S", str(ppid)] + ["0"] * 17 + [str(starttime), "0", "0"]
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


def _make_firewall_allowing_unprivileged() -> FirewallSummary:
    return FirewallSummary(
        availability="available",
        running=True,
        default_zone="FedoraWorkstation",
        active_zones=[
            FirewallZoneInfo(
                name="FedoraWorkstation",
                target="default",
                interfaces=["wlp4s0"],
                services=["ssh"],
                ports=["1025-65535/udp", "1025-65535/tcp"],
            ),
            FirewallZoneInfo(
                name="trusted",
                target="ACCEPT",
                interfaces=["tailscale0"],
            ),
        ],
    )


def _setup_base_proc_tables(
    root: Path,
    *,
    tcp_rows: list[str] | None = None,
    tcp6_rows: list[str] | None = None,
    udp_rows: list[str] | None = None,
    udp6_rows: list[str] | None = None,
    ephemeral_range: str | None = "32768\t60999\n",
) -> tuple[Path, Path]:
    proc_net = root / "proc_net"
    proc_root = root / "proc"
    proc_root.mkdir(parents=True, exist_ok=True)

    header = "  sl local_address rem_address st tx_queue:rx_queue tr tm->when retrnsmt uid timeout inode"
    _write(proc_net / "tcp", "\n".join([header, *(tcp_rows or [])]) + "\n")
    _write(proc_net / "tcp6", "\n".join([header, *(tcp6_rows or [])]) + "\n")
    _write(proc_net / "udp", "\n".join([header, *(udp_rows or [])]) + "\n")
    _write(proc_net / "udp6", "\n".join([header, *(udp6_rows or [])]) + "\n")

    if ephemeral_range is not None:
        _write(proc_root / "sys" / "net" / "ipv4" / "ip_local_port_range", ephemeral_range)
    return proc_net, proc_root


def _create_gvfsd_wsdd_tree(
    proc_root: Path,
    *,
    child_pid: int = 3992,
    parent_pid: int = 3986,
    uid: int = 1000,
    inodes: tuple[int, ...] = (50004, 50005),
    child_comm: str = "wsdd",
    child_unit: str = "gvfs-daemon.service",
    child_exe: str = "/usr/bin/python3.15",
    child_argv: tuple[str, ...] | None = None,
    child_uid_line: str | None = None,
    parent_exe: str = "/usr/libexec/gvfsd-wsdd",
    parent_unit: str = "gvfs-daemon.service",
    parent_uid_line: str | None = None,
    create_parent: bool = True,
    create_exe: bool = True,
    create_cmdline: bool = True,
    create_status: bool = True,
    starttime: int = 12345,
) -> None:
    if child_argv is None:
        child_argv = (
            "/usr/bin/python3",
            "/usr/bin/wsdd",
            "--no-host",
            "--discovery",
            "--listen",
            f"/run/user/{uid}/gvfsd/wsdd",
        )
    if child_uid_line is None:
        child_uid_line = f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}"
    if parent_uid_line is None:
        parent_uid_line = f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}"

    cdir = proc_root / str(child_pid)
    _write(cdir / "comm", f"{child_comm}\n")
    _write(
        cdir / "cgroup",
        f"0::/user.slice/user-{uid}.slice/user@{uid}.service/session.slice/{child_unit}\n",
    )
    _write(cdir / "stat", _make_proc_stat(child_pid, child_comm, parent_pid, starttime=starttime))
    if create_status:
        _write(cdir / "status", f"Name:\t{child_comm}\nPPid:\t{parent_pid}\n{child_uid_line}\n")
    if create_exe:
        os.symlink(child_exe, cdir / "exe")
    if create_cmdline:
        _write_bytes(cdir / "cmdline", b"\x00".join(a.encode("utf-8") for a in child_argv) + b"\x00")
    fd_dir = cdir / "fd"
    fd_dir.mkdir(parents=True, exist_ok=True)
    for idx, inode in enumerate(inodes, start=9):
        os.symlink(f"socket:[{inode}]", fd_dir / str(idx))

    if create_parent:
        pdir = proc_root / str(parent_pid)
        _write(pdir / "comm", "gvfsd-wsdd\n")
        _write(
            pdir / "cgroup",
            f"0::/user.slice/user-{uid}.slice/user@{uid}.service/session.slice/{parent_unit}\n",
        )
        _write(pdir / "status", f"Name:\tgvfsd-wsdd\nPPid:\t2728\n{parent_uid_line}\n")
        os.symlink(parent_exe, pdir / "exe")


# ---------------------------------------------------------------------------
# Positive tests (1-3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("python_exe", ["/usr/bin/python3.15", "/usr/bin/python3.13", "/usr/bin/python3"])
def test_legitimate_gvfsd_wsdd_ephemeral_wildcard_udp_and_udp6(tmp_path: Path, python_exe: str) -> None:
    # 0x8D51 = 36177, 0xA558 = 42328 (both within 32768..60999)
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 50004 2"
        ],
        udp6_rows=[
            "   0: 00000000000000000000000000000000:A558 "
            "00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 50005 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, child_exe=python_exe, inodes=(50004, 50005))

    listeners, avail, _ = collect_listening_sockets(
        proc_net_root=proc_net,
        proc_root=proc_root,
        firewall=_make_firewall_allowing_unprivileged(),
        current_uid=1000,
    )
    assert avail == "available"
    assert len(listeners) == 2
    for sock in listeners:
        assert sock.classification == "known_expected_application"
        assert sock.application_label == "SMB/WS-Discovery helper (gvfsd-wsdd)"
        assert sock.severity == "info"
        assert sock.is_wildcard_bind is True
        assert sock.external_reachability_verified is False
        assert sock.firewall_permits_port is True
        # Never leak raw cmdline text in notes
        assert all("--listen" not in n and "/run/user/" not in n for n in sock.notes)


def test_legitimate_gvfsd_wsdd_discovery_port_3702_non_wildcard_addresses(tmp_path: Path) -> None:
    # 0x0E76 = 3702
    # FAFFFFEF -> 239.255.255.250 (WS-Discovery IPv4 multicast)
    # 8201A8C0 -> 192.168.1.130 (RFC1918 private)
    # 245D4464 -> 100.68.93.36 (RFC6598 CGNAT / Tailscale)
    # 000002FF00000000000000000C000000 -> ff02::c (WS-Discovery IPv6 multicast)
    # 000080FE000000009AC46583B2921C25 -> fe80::... (IPv6 link-local)
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: FAFFFFEF:0E76 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 50011 2",
            "   1: 8201A8C0:0E76 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 50012 2",
            "   2: 245D4464:0E76 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 50013 2",
        ],
        udp6_rows=[
            "   0: 000002FF00000000000000000C000000:0E76 "
            "00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 50014 2",
            "   1: 000080FE000000009AC46583B2921C25:0E76 "
            "00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 50015 2",
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(50011, 50012, 50013, 50014, 50015))

    listeners, _, _ = collect_listening_sockets(
        proc_net_root=proc_net,
        proc_root=proc_root,
        firewall=_make_firewall_allowing_unprivileged(),
        current_uid=1000,
    )
    assert len(listeners) == 5
    for sock in listeners:
        assert sock.port == 3702
        assert sock.is_wildcard_bind is False
        assert sock.classification == "known_expected_application"
        assert sock.application_label == "SMB/WS-Discovery helper (gvfsd-wsdd)"


# ---------------------------------------------------------------------------
# Negative and adversarial tests (4-17)
# ---------------------------------------------------------------------------


def test_adversarial_same_uid_pr_set_name_comm_spoof_rejected(tmp_path: Path) -> None:
    """Test 4: Arbitrary same-UID process setting comm='wsdd' via PR_SET_NAME must NOT match."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51001 2"
        ],
    )
    _create_gvfsd_wsdd_tree(
        proc_root,
        child_pid=9001,
        parent_pid=9000,
        inodes=(51001,),
        child_comm="wsdd",
        child_unit="app-org.gnome.Terminal.scope",
        child_exe="/home/husain/evil-bin",
        child_argv=("/home/husain/evil-bin",),
        parent_exe="/usr/bin/bash",
        parent_unit="app-org.gnome.Terminal.scope",
    )

    listeners, _, _ = collect_listening_sockets(
        proc_net_root=proc_net,
        proc_root=proc_root,
        firewall=_make_firewall_allowing_unprivileged(),
        current_uid=1000,
    )
    assert len(listeners) == 1
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None


def test_adversarial_unrelated_process_inside_gvfs_daemon_service_rejected(tmp_path: Path) -> None:
    """Test 5: Another process inside the umbrella gvfs-daemon.service must NOT match."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51002 2"
        ],
    )
    _create_gvfsd_wsdd_tree(
        proc_root,
        child_pid=3980,
        parent_pid=2728,
        inodes=(51002,),
        child_comm="gvfsd-dnssd",
        child_unit="gvfs-daemon.service",
        child_exe="/usr/libexec/gvfsd-dnssd",
        child_argv=("/usr/libexec/gvfsd-dnssd", "--spawner", ":1.4"),
        parent_exe="/usr/libexec/gvfsd",
        parent_unit="gvfs-daemon.service",
    )

    listeners, _, _ = collect_listening_sockets(
        proc_net_root=proc_net,
        proc_root=proc_root,
        firewall=_make_firewall_allowing_unprivileged(),
        current_uid=1000,
    )
    assert len(listeners) == 1
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None


@pytest.mark.parametrize(
    "bad_exe",
    [
        "/tmp/python3",
        "/home/husain/.local/bin/python3",
        "/usr/bin/ncat",
        "/usr/bin/python3.15 (deleted)",
    ],
)
def test_adversarial_correct_comm_and_unit_but_bad_executable_rejected(tmp_path: Path, bad_exe: str) -> None:
    """Test 6: Correct comm/unit/parent/cmdline with non-system or deleted exe must fail."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51003 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51003,), child_exe=bad_exe)

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None


@pytest.mark.parametrize(
    ("parent_exe", "parent_unit", "parent_uid_line"),
    [
        ("/usr/libexec/gvfsd", "gvfs-daemon.service", "Uid:\t1000\t1000\t1000\t1000"),
        ("/usr/bin/bash", "gvfs-daemon.service", "Uid:\t1000\t1000\t1000\t1000"),
        ("/usr/libexec/gvfsd-wsdd", "app.slice.scope", "Uid:\t1000\t1000\t1000\t1000"),
        ("/usr/libexec/gvfsd-wsdd", "gvfs-daemon.service", "Uid:\t0\t0\t0\t0"),
    ],
)
def test_adversarial_correct_exe_but_wrong_parent_rejected(
    tmp_path: Path,
    parent_exe: str,
    parent_unit: str,
    parent_uid_line: str,
) -> None:
    """Test 7: Correct child exe/cmdline/unit but wrong parent exe, unit, or UID must fail."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51004 2"
        ],
    )
    _create_gvfsd_wsdd_tree(
        proc_root,
        inodes=(51004,),
        parent_exe=parent_exe,
        parent_unit=parent_unit,
        parent_uid_line=parent_uid_line,
    )

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None


@pytest.mark.parametrize(
    "bad_argv",
    [
        (
            "/usr/bin/python3",
            "/tmp/wsdd",
            "--no-host",
            "--discovery",
            "--listen",
            "/run/user/1000/gvfsd/wsdd",
        ),
        (
            "/usr/bin/python3",
            "-c",
            "import socket",
            "--no-host",
            "--discovery",
            "--listen",
            "/run/user/1000/gvfsd/wsdd",
        ),
        (
            "/usr/bin/python3",
            "/usr/bin/wsdd",
            "--discovery",
            "--listen",
            "/run/user/1000/gvfsd/wsdd",
        ),  # missing --no-host
        (
            "/usr/bin/python3",
            "/usr/bin/wsdd",
            "--no-host",
            "--listen",
            "/run/user/1000/gvfsd/wsdd",
        ),  # missing --discovery
        (
            "/usr/bin/python3",
            "/usr/bin/wsdd",
            "--no-host",
            "--discovery",
            "--host",
            "--listen",
            "/run/user/1000/gvfsd/wsdd",
        ),
        ("/usr/bin/python3", "/usr/bin/wsdd", "--no-host", "--discovery", "--listen", "/tmp/wsdd"),
        (
            "/usr/bin/python3",
            "/usr/bin/wsdd",
            "--no-host",
            "--discovery",
            "--listen",
            "/run/user/1000/gvfsd/../evil",
        ),
        (
            "/usr/bin/python3",
            "/usr/bin/wsdd",
            "--no-host",
            "--discovery",
            "--listen",
            "/run/user/9999/gvfsd/wsdd",
        ),
    ],
)
def test_adversarial_correct_parent_but_invalid_cmdline_rejected(
    tmp_path: Path, bad_argv: tuple[str, ...]
) -> None:
    """Test 8: Correct parent and exe with tampered or host-mode cmdline must fail."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51005 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51005,), child_argv=bad_argv)

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None


def test_adversarial_different_uid_rejected(tmp_path: Path) -> None:
    """Test 9: Different socket owner UID or mismatched /proc/<pid>/status UID must fail."""
    # Case A: socket owned by UID 0 (unreadable /proc -> permission_limited)
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path / "case_a",
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000    0 0 51006 2"
        ],
    )
    listeners_a, _, _ = collect_listening_sockets(
        proc_net_root=proc_net, proc_root=proc_root, current_uid=1000
    )
    assert listeners_a[0].classification == "permission_limited_listener"
    assert listeners_a[0].application_label is None

    # Case B: socket table says UID 1000 but /proc/<pid>/status reports UID 1001
    proc_net_b, proc_root_b = _setup_base_proc_tables(
        tmp_path / "case_b",
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51007 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root_b, inodes=(51007,), child_uid_line="Uid:\t1001\t1001\t1001\t1001")
    listeners_b, _, _ = collect_listening_sockets(
        proc_net_root=proc_net_b, proc_root=proc_root_b, current_uid=1000
    )
    assert listeners_b[0].classification == "unidentified_listener"
    assert listeners_b[0].application_label is None


def test_adversarial_tcp_protocol_rejected_even_with_valid_wsdd_identity(tmp_path: Path) -> None:
    """Test 10: TCP/TCP6 listeners from wsdd identity must NEVER be excused."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        tcp_rows=[
            "   0: 00000000:8D51 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 51008 1"
        ],
        tcp6_rows=[
            "   0: 00000000000000000000000000000000:A558 "
            "00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 51009 1"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51008, 51009))

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert len(listeners) == 2
    for sock in listeners:
        assert sock.protocol in ("tcp", "tcp6")
        assert sock.classification == "unidentified_listener"
        assert sock.application_label is None


def test_adversarial_udp_outside_validated_ephemeral_range_rejected(tmp_path: Path) -> None:
    """Test 11: Wildcard UDP ports below low (20000=0x4E20) or above high (62000=0xF230) must fail."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:4E20 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51010 2",
            "   1: 00000000:F230 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51011 2",
        ],
        ephemeral_range="32768\t60999\n",
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51010, 51011))

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert len(listeners) == 2
    for sock in listeners:
        assert sock.classification == "unidentified_listener"
        assert sock.application_label is None
        assert any("port_outside_ephemeral_range" in n for n in sock.notes)


def test_adversarial_port_3702_wildcard_and_non_discovery_addresses_rejected(tmp_path: Path) -> None:
    """Test 12: Wildcard 0.0.0.0/::, public unicast 8.8.8.8, and mDNS 224.0.0.251 on 3702 fail."""
    # 08080808 -> 8.8.8.8, FB0000E0 -> 224.0.0.251
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:0E76 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51012 2",
            "   1: 08080808:0E76 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51013 2",
            "   2: FB0000E0:0E76 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51014 2",
        ],
        udp6_rows=[
            "   0: 00000000000000000000000000000000:0E76 "
            "00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51015 2",
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51012, 51013, 51014, 51015))

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert len(listeners) == 4
    for sock in listeners:
        assert sock.port == 3702
        assert sock.classification == "unidentified_listener"
        assert sock.application_label is None


@pytest.mark.parametrize(
    "missing_kwargs",
    [
        {"create_exe": False},
        {"create_cmdline": False},
        {"create_status": False},
        {"create_parent": False},
    ],
)
def test_adversarial_missing_proc_evidence_fails_closed(
    tmp_path: Path, missing_kwargs: dict[str, Any]
) -> None:
    """Test 13: Any missing /proc identity file must classify conservatively as unidentified."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51016 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51016,), **missing_kwargs)

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert len(listeners) == 1
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None


def test_adversarial_permission_denied_proc_metadata_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 14: PermissionError reading /proc/<pid>/exe must fail closed without raising."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51017 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51017,))

    real_readlink = os.readlink

    def _deny_exe(path: Any, *args: Any, **kwargs: Any) -> str:
        if str(path).endswith("/3992/exe"):
            raise PermissionError("EACCES on /proc/3992/exe")
        return real_readlink(path, *args, **kwargs)

    monkeypatch.setattr(socket_inventory.os, "readlink", _deny_exe)
    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert len(listeners) == 1
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None
    assert any("permission_denied" in n for n in listeners[0].notes)


@pytest.mark.parametrize(
    "bad_range",
    [
        None,  # file missing
        "",
        "garbage\n",
        "32768\n",
        "500 60999\n",  # privileged low port
        "60999 32768\n",  # inverted
        "32768 70000\n",  # > 65535
    ],
)
def test_adversarial_malformed_or_missing_ephemeral_port_range_fails_closed(
    tmp_path: Path, bad_range: str | None
) -> None:
    """Test 15: Unavailable or malformed ip_local_port_range must fail closed."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51018 2"
        ],
        ephemeral_range=bad_range,
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51018,))

    range_path = proc_root / "sys" / "net" / "ipv4" / "ip_local_port_range"
    assert read_ephemeral_port_range(range_path) is None

    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert len(listeners) == 1
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None
    assert any("ephemeral_port_range_unavailable" in n for n in listeners[0].notes)


def test_adversarial_pid_disappearance_during_inspection_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 16: Process exiting between inode scan and identity inspection fails closed."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51019 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51019,))

    real_inspect = inspect_process_identity

    def _vanishing_inspect(p_root: Path, pid: int, **kwargs: Any):
        # Remove /proc/<pid> before inspection completes to simulate process exit race
        import shutil

        shutil.rmtree(p_root / str(pid), ignore_errors=True)
        return real_inspect(p_root, pid, **kwargs)

    monkeypatch.setattr(socket_inventory, "inspect_process_identity", _vanishing_inspect)
    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert len(listeners) == 1
    assert listeners[0].classification == "unidentified_listener"
    assert listeners[0].application_label is None
    assert any("pid_disappeared" in n for n in listeners[0].notes)


def test_adversarial_inconsistent_identity_between_inspection_steps_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test 17: Mid-inspection starttime change or inode loss (PID reuse) fails closed."""
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path / "case_reuse",
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51020 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root, inodes=(51020,), starttime=1000)

    # Simulate starttime changing between pre-read and post-read (PID reuse race)
    calls = {"n": 0}

    def _changing_starttime(_pid_dir: Path) -> str:
        calls["n"] += 1
        return "1000" if calls["n"] == 1 else "9999"

    monkeypatch.setattr(socket_inventory, "_read_proc_stat_starttime", _changing_starttime)
    listeners, _, _ = collect_listening_sockets(proc_net_root=proc_net, proc_root=proc_root, current_uid=1000)
    assert listeners[0].classification == "unidentified_listener"
    assert any("inconsistent_identity" in n for n in listeners[0].notes)

    # Simulate socket inode no longer owned by pid on post-check
    proc_net_2, proc_root_2 = _setup_base_proc_tables(
        tmp_path / "case_inode",
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 51021 2"
        ],
    )
    _create_gvfsd_wsdd_tree(proc_root_2, inodes=(51021,))
    ev = inspect_process_identity(
        proc_root_2,
        3992,
        expected_inode=99999,  # different inode -> post-check must fail
        expected_comm="wsdd",
        expected_unit="gvfs-daemon.service",
    )
    assert ev.consistent is False
    assert ev.inode_confirmed is False
    assert ev.failure_reason == "inode_no_longer_owned"


# ---------------------------------------------------------------------------
# Regression & cross-collector consistency tests (18-21)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_regression_hermes_9120_and_cross_collector_and_health_engine_consistency(
    tmp_path: Path,
) -> None:
    """Tests 18-21: Hermes 9120, verified wsdd, and spoofed wsdd across collectors & HealthEngine."""
    # Sockets:
    # - TCP 9120 (0x23A0) owned by hermes-gateway.service -> known_expected_application
    # - UDP 36177 (0x8D51) owned by verified gvfsd-wsdd -> known_expected_application
    # - UDP 42328 (0xA558) owned by spoofed comm='wsdd' outside gvfs -> unidentified_listener (attention!)
    proc_net, proc_root = _setup_base_proc_tables(
        tmp_path,
        tcp_rows=[
            "   0: 00000000:23A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 60001 1"
        ],
        udp_rows=[
            "   0: 00000000:8D51 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 60002 2",
            "   1: 00000000:A558 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 60003 2",
        ],
    )

    # Hermes Webapp process (existing minimal /proc fixture without exe/cmdline still works)
    _write(proc_root / "26689" / "comm", "hermes\n")
    _write(
        proc_root / "26689" / "cgroup",
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hermes-gateway.service\n",
    )
    h_fd = proc_root / "26689" / "fd"
    h_fd.mkdir(parents=True, exist_ok=True)
    os.symlink("socket:[60001]", h_fd / "10")

    # Verified gvfsd-wsdd process
    _create_gvfsd_wsdd_tree(proc_root, child_pid=3992, parent_pid=3986, inodes=(60002,))

    # Spoofed same-UID process with comm='wsdd'
    _create_gvfsd_wsdd_tree(
        proc_root,
        child_pid=7777,
        parent_pid=7770,
        inodes=(60003,),
        child_comm="wsdd",
        child_unit="app-evil.scope",
        child_exe="/tmp/spoof",
        child_argv=("/tmp/spoof",),
        parent_exe="/usr/bin/bash",
        parent_unit="app-evil.scope",
    )

    # Minimal sysfs & security fixtures
    sys_net = tmp_path / "sys_net"
    _write(sys_net / "wlp4s0" / "operstate", "up\n")
    _write(sys_net / "wlp4s0" / "carrier", "1\n")
    _write(sys_net / "wlp4s0" / "type", "1\n")

    selinux_fs = tmp_path / "selinuxfs"
    _write(selinux_fs / "enforce", "1\n")
    _write(selinux_fs / "policyvers", "35\n")
    selinux_cfg = tmp_path / "selinux_config"
    _write(selinux_cfg, "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
    lockdown = tmp_path / "lockdown"
    _write(lockdown, "none [integrity] confidentiality\n")
    proc_sys_kernel = tmp_path / "proc_sys_kernel"
    _write(proc_sys_kernel / "kptr_restrict", "0\n")
    mounts = tmp_path / "mounts"
    _write(mounts, "selinuxfs /sys/fs/selinux selinuxfs rw 0 0\n")

    async def _dbus_transport(
        _bus: DbusBusKind,
        service: str,
        _path: str,
        _iface: str,
        member: str,
        _sig: str,
        _body: list[Any],
        _timeout: float,
    ) -> DbusCallResult:
        if service == "org.fedoraproject.FirewallD1" and member == "getActiveZones":
            return DbusCallResult(
                ok=True, value={"FedoraWorkstation": {"interfaces": ["wlp4s0"], "sources": []}}
            )
        if service == "org.fedoraproject.FirewallD1" and member == "getZoneSettings2":
            return DbusCallResult(
                ok=True,
                value={
                    "target": "default",
                    "services": ["ssh"],
                    "ports": [["1025-65535", "tcp"], ["1025-65535", "udp"]],
                },
            )
        if service == "org.freedesktop.systemd1" and member == "ListUnitsByNames":
            return DbusCallResult(
                ok=True,
                value=[["auditd.service", "Audit", "loaded", "active", "running", "", "/", 0, "", "/"]],
            )
        return DbusCallResult(ok=False, availability="unsupported")

    dbus = ReadOnlyDbusClient(transport_fn=_dbus_transport)
    net_col = NetworkCollector(
        dbus_client=dbus,
        sys_net_root=sys_net,
        proc_net_root=proc_net,
        proc_root=proc_root,
        net_if_addrs_fn=dict,
        current_uid=1000,
    )
    sec_col = SecurityCollector(
        dbus_client=dbus,
        selinux_fs_root=selinux_fs,
        selinux_config_path=selinux_cfg,
        lockdown_path=lockdown,
        proc_sys_kernel_root=proc_sys_kernel,
        mounts_path=mounts,
        proc_net_root=proc_net,
        proc_root=proc_root,
        current_uid=1000,
    )

    net_snap, _ = await net_col.collect()
    sec_snap, _ = await sec_col.collect()
    assert net_snap is not None and sec_snap is not None

    net_by_port = {
        (s.protocol, s.port): (s.classification, s.application_label) for s in net_snap.listening_sockets
    }
    sec_by_port = {
        (s.protocol, s.port): (s.classification, s.application_label)
        for s in sec_snap.listener_summary.listeners
    }
    assert net_by_port == sec_by_port
    assert net_by_port[("tcp", 9120)] == (
        "known_expected_application",
        "Hermes Webapp (hermes-gateway.service)",
    )
    assert net_by_port[("udp", 36177)] == (
        "known_expected_application",
        "SMB/WS-Discovery helper (gvfsd-wsdd)",
    )
    assert net_by_port[("udp", 42328)] == ("unidentified_listener", None)
    assert sec_snap.listener_summary.known_expected_count == 2
    assert sec_snap.listener_summary.unidentified_wildcard_count == 1

    # HealthEngine: verified wsdd -> info (no incident), spoofed wsdd -> attention (incident)
    obs = normalize_network(net_snap)
    assessment = HealthEngine().evaluate(obs).domains["network"]
    known_findings = [f for f in assessment.findings if f.rule_id == "network.listener.known_expected"]
    unid_findings = [f for f in assessment.findings if f.rule_id == "network.listener.unidentified_wildcard"]
    assert {f.evidence["port"] for f in known_findings} == {9120, 36177}
    assert all(f.severity == "info" and f.is_incident_candidate is False for f in known_findings)
    assert len(unid_findings) == 1
    assert unid_findings[0].evidence["protocol"] == "udp"
    assert "42328" in unid_findings[0].title
    assert unid_findings[0].severity == "attention"
    assert unid_findings[0].is_incident_candidate is True
