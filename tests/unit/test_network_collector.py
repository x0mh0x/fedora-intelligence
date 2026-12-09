"""Unit tests for M1-C2 NetworkCollector: interfaces, NM, resolved, FirewallD, Hermes 9120."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from fedora_intelligence.daemon.collectors.dbus_client import (
    DbusBusKind,
    DbusCallResult,
    ReadOnlyDbusClient,
)
from fedora_intelligence.daemon.collectors.network_collector import NetworkCollector
from fedora_intelligence.daemon.scheduler import CollectorScheduler


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@dataclass
class _FakeAddr:
    family: int
    address: str


def _build_network_fixture(root: Path) -> tuple[Path, Path, Path, dict[str, list[_FakeAddr]]]:
    sys_net = root / "sys_net"

    # lo
    _write(sys_net / "lo" / "ifindex", "1\n")
    _write(sys_net / "lo" / "operstate", "unknown\n")
    _write(sys_net / "lo" / "flags", "0x49\n")  # UP | LOOPBACK | RUNNING
    _write(sys_net / "lo" / "mtu", "65536\n")
    _write(sys_net / "lo" / "address", "00:00:00:00:00:00\n")
    _write(sys_net / "lo" / "carrier", "1\n")
    _write(sys_net / "lo" / "statistics" / "rx_bytes", "1000\n")
    _write(sys_net / "lo" / "statistics" / "tx_bytes", "1000\n")

    # wlp4s0 (Wi-Fi up)
    (sys_net / "wlp4s0" / "wireless").mkdir(parents=True, exist_ok=True)
    _write(sys_net / "wlp4s0" / "ifindex", "4\n")
    _write(sys_net / "wlp4s0" / "operstate", "up\n")
    _write(sys_net / "wlp4s0" / "flags", "0x1043\n")  # UP | BROADCAST | RUNNING | MULTICAST
    _write(sys_net / "wlp4s0" / "mtu", "1500\n")
    _write(sys_net / "wlp4s0" / "address", "aa:bb:cc:dd:ee:ff\n")
    _write(sys_net / "wlp4s0" / "carrier", "1\n")
    _write(sys_net / "wlp4s0" / "statistics" / "rx_bytes", "500000\n")
    _write(sys_net / "wlp4s0" / "statistics" / "tx_bytes", "250000\n")
    _write(sys_net / "wlp4s0" / "statistics" / "rx_packets", "400\n")
    _write(sys_net / "wlp4s0" / "statistics" / "tx_packets", "300\n")
    _write(sys_net / "wlp4s0" / "statistics" / "rx_errors", "0\n")
    _write(sys_net / "wlp4s0" / "statistics" / "tx_errors", "0\n")
    _write(sys_net / "wlp4s0" / "statistics" / "rx_dropped", "1\n")
    _write(sys_net / "wlp4s0" / "statistics" / "tx_dropped", "0\n")

    # tailscale0 (tunnel up)
    _write(sys_net / "tailscale0" / "ifindex", "5\n")
    _write(sys_net / "tailscale0" / "operstate", "unknown\n")
    _write(sys_net / "tailscale0" / "flags", "0x1051\n")  # UP | POINTOPOINT | RUNNING | MULTICAST
    _write(sys_net / "tailscale0" / "mtu", "1280\n")
    _write(sys_net / "tailscale0" / "carrier", "1\n")
    _write(sys_net / "tailscale0" / "type", "65534\n")

    # enp0s31f6 (ethernet down)
    _write(sys_net / "enp0s31f6" / "ifindex", "2\n")
    _write(sys_net / "enp0s31f6" / "operstate", "down\n")
    _write(sys_net / "enp0s31f6" / "flags", "0x1002\n")
    _write(sys_net / "enp0s31f6" / "type", "1\n")
    _write(sys_net / "enp0s31f6" / "carrier", "0\n")

    # /proc/net/tcp:
    # - 0.0.0.0:9120 (0x23A0) owned by uid 1000, inode 50001 (Hermes Webapp)
    # - 127.0.0.53:53 (0x0035) owned by uid 193, inode 50002 (systemd-resolved loopback)
    # - 0.0.0.0:8080 (0x1F90) owned by uid 0, inode 50003 (root listener -> permission_limited)
    proc_net = root / "proc_net"
    _write(
        proc_net / "tcp",
        "\n".join(
            [
                "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode",
                "   0: 00000000:23A0 00000000:0000 0A 00:00 00:00 00000000 1000 0 50001 1",
                "   1: 3500007F:0035 00000000:0000 0A 00:00 00:00 00000000  193 0 50002 1",
                "   2: 00000000:1F90 00000000:0000 0A 00:00 00:00 00000000    0 0 50003 1",
                "   3: 0100007F:9999 0100007F:1234 01 00:00 00:00 00000000 1000 0 50099 1",
            ]
        )
        + "\n",
    )
    _write(proc_net / "tcp6", "  sl local_address rem_address st tx rx tr tm ret uid timeout inode\n")
    _write(proc_net / "udp", "  sl local_address rem_address st tx rx tr tm ret uid timeout inode\n")
    _write(proc_net / "udp6", "  sl local_address rem_address st tx rx tr tm ret uid timeout inode\n")

    # /proc/<pid> for Hermes Gateway (PID 26689, current UID 1000)
    proc_root = root / "proc"
    _write(proc_root / "26689" / "comm", "hermes\n")
    _write(
        proc_root / "26689" / "cgroup",
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hermes-gateway.service\n",
    )
    fd_dir = proc_root / "26689" / "fd"
    fd_dir.mkdir(parents=True, exist_ok=True)
    os.symlink("socket:[50001]", fd_dir / "12")

    addrs = {
        "lo": [_FakeAddr(socket.AF_INET, "127.0.0.1"), _FakeAddr(socket.AF_INET6, "::1")],
        "wlp4s0": [
            _FakeAddr(socket.AF_INET, "192.168.1.42"),
            _FakeAddr(socket.AF_INET6, "fe80::1%wlp4s0"),
        ],
        "tailscale0": [
            _FakeAddr(socket.AF_INET, "100.68.93.36"),
            _FakeAddr(socket.AF_INET6, "fd7a:115c:a1e0::36"),
        ],
        "enp0s31f6": [],
    }
    return sys_net, proc_net, proc_root, addrs


def _make_full_dbus_transport(
    recorded: list[tuple[str, str, str]],
    *,
    nm_fail: DbusCallResult | None = None,
    dns_fail: DbusCallResult | None = None,
    fw_fail: DbusCallResult | None = None,
) -> Any:
    async def _transport(
        _bus: DbusBusKind,
        service: str,
        object_path: str,
        _iface: str,
        member: str,
        _sig: str,
        body: list[Any],
        _timeout: float,
    ) -> DbusCallResult:
        recorded.append((service, object_path, member))
        if service == "org.freedesktop.NetworkManager":
            if nm_fail is not None:
                return nm_fail
            if object_path == "/org/freedesktop/NetworkManager":
                return DbusCallResult(
                    ok=True,
                    value={
                        "State": 70,
                        "Connectivity": 4,
                        "WirelessEnabled": True,
                        "Devices": [
                            "/org/freedesktop/NetworkManager/Devices/4",
                            "/org/freedesktop/NetworkManager/Devices/6",
                        ],
                        "ActiveConnections": [
                            "/org/freedesktop/NetworkManager/ActiveConnection/2",
                            "/org/freedesktop/NetworkManager/ActiveConnection/3",
                        ],
                    },
                )
            if object_path == "/org/freedesktop/NetworkManager/Devices/4":
                return DbusCallResult(ok=True, value={"Interface": "wlp4s0", "DeviceType": 2, "State": 100})
            if object_path == "/org/freedesktop/NetworkManager/Devices/6":
                return DbusCallResult(
                    ok=True, value={"Interface": "tailscale0", "DeviceType": 16, "State": 100}
                )
            if object_path == "/org/freedesktop/NetworkManager/ActiveConnection/2":
                return DbusCallResult(
                    ok=True,
                    value={
                        "Id": "Home",
                        "Type": "802-11-wireless",
                        "State": 2,
                        "Devices": ["/org/freedesktop/NetworkManager/Devices/4"],
                        "Vpn": False,
                    },
                )
            if object_path == "/org/freedesktop/NetworkManager/ActiveConnection/3":
                return DbusCallResult(
                    ok=True,
                    value={
                        "Id": "tailscale0",
                        "Type": "tun",
                        "State": 2,
                        "Devices": ["/org/freedesktop/NetworkManager/Devices/6"],
                        "Vpn": False,
                    },
                )

        if service == "org.freedesktop.resolve1":
            if dns_fail is not None:
                return dns_fail
            return DbusCallResult(
                ok=True,
                value={
                    "DNS": [
                        [4, socket.AF_INET, socket.inet_pton(socket.AF_INET, "192.168.1.1")],
                        [5, socket.AF_INET, socket.inet_pton(socket.AF_INET, "100.100.100.100")],
                        [5, socket.AF_INET6, socket.inet_pton(socket.AF_INET6, "fd7a:115c:a1e0::53")],
                    ],
                    "Domains": [
                        [4, "lan", False],
                        [5, "example.ts.net", False],
                        [5, "ts.net", True],
                    ],
                    "DNSStubListener": "yes",
                    "DNSSEC": "no",
                    "DNSOverTLS": "no",
                    "ResolvConfMode": "stub",
                },
            )

        if service == "org.fedoraproject.FirewallD1":
            if fw_fail is not None:
                return fw_fail
            if member == "getDefaultZone":
                return DbusCallResult(ok=True, value="FedoraWorkstation")
            if member == "getActiveZones":
                return DbusCallResult(
                    ok=True,
                    value={
                        "FedoraWorkstation": {"interfaces": ["wlp4s0"], "sources": []},
                        "trusted": {"interfaces": ["tailscale0"], "sources": []},
                    },
                )
            if member == "getZoneSettings2":
                zone = body[0]
                if zone == "FedoraWorkstation":
                    return DbusCallResult(
                        ok=True,
                        value={
                            "target": "default",
                            "services": ["dhcpv6-client", "ssh", "samba-client"],
                            "ports": [["1025-65535", "udp"], ["1025-65535", "tcp"]],
                            "rules_str": [],
                            "masquerade": False,
                            "forward": True,
                        },
                    )
                if zone == "trusted":
                    return DbusCallResult(
                        ok=True,
                        value={
                            "target": "ACCEPT",
                            "services": [],
                            "ports": [],
                            "rules_str": [],
                            "masquerade": False,
                            "forward": True,
                        },
                    )

        return DbusCallResult(ok=False, availability="unsupported", error_message="Unexpected call")

    return _transport


@pytest.mark.asyncio
async def test_network_collector_full_fedora_fixture_and_hermes_9120(tmp_path: Path) -> None:
    sys_net, proc_net, proc_root, addrs = _build_network_fixture(tmp_path)
    recorded: list[tuple[str, str, str]] = []
    client = ReadOnlyDbusClient(transport_fn=_make_full_dbus_transport(recorded))

    collector = NetworkCollector(
        dbus_client=client,
        sys_net_root=sys_net,
        proc_net_root=proc_net,
        proc_root=proc_root,
        net_if_addrs_fn=lambda: addrs,
        current_uid=1000,
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"

    # Interfaces
    by_name = {i.name: i for i in snap.interfaces}
    assert by_name["wlp4s0"].interface_type == "wifi"
    assert by_name["wlp4s0"].oper_state == "up"
    assert by_name["wlp4s0"].admin_state == "up"
    assert by_name["wlp4s0"].ipv4_addresses == ["192.168.1.42"]
    assert by_name["wlp4s0"].ipv6_addresses == ["fe80::1"]  # %wlp4s0 zone stripped
    assert by_name["wlp4s0"].rx_bytes == 500000
    assert by_name["wlp4s0"].rx_dropped == 1
    assert by_name["tailscale0"].interface_type == "tailscale_tun"
    assert by_name["enp0s31f6"].oper_state == "down"

    # NetworkManager
    assert snap.network_manager.availability == "available"
    assert snap.network_manager.state == "connected_global"
    assert snap.network_manager.connectivity == "full"
    assert snap.network_manager.tailscale_present is True
    assert snap.network_manager.vpn_present is True

    # DNS (systemd-resolved)
    assert snap.dns.availability == "available"
    assert snap.dns.service_available is True
    assert snap.dns.search_domains == ["lan", "example.ts.net"]
    assert snap.dns.routing_domains_count == 1
    assert {(s.address, s.family, s.interface) for s in snap.dns.servers} == {
        ("192.168.1.1", "ipv4", "wlp4s0"),
        ("100.100.100.100", "ipv4", "tailscale0"),
        ("fd7a:115c:a1e0::53", "ipv6", "tailscale0"),
    }

    # FirewallD
    assert snap.firewall.running is True
    assert snap.firewall.default_zone == "FedoraWorkstation"
    fw_zones = {z.name: z for z in snap.firewall.active_zones}
    assert "1025-65535/tcp" in fw_zones["FedoraWorkstation"].ports
    assert "ssh" in fw_zones["FedoraWorkstation"].services
    assert fw_zones["trusted"].target == "ACCEPT"

    # Listeners: strictly separate existence, firewall permission, potential interfaces, verified reachability
    by_port = {s.port: s for s in snap.listening_sockets}
    assert 22 not in by_port  # Firewall permits ssh, but port 22 is NOT listening!
    assert 0x9999 not in by_port  # ESTABLISHED connection excluded from listeners

    # Hermes Webapp on TCP 9120 -> known_expected_application, INFO, no false alert
    hermes_sock = by_port[9120]
    assert hermes_sock.bind_address == "0.0.0.0"
    assert hermes_sock.is_wildcard_bind is True
    assert hermes_sock.pid == 26689
    assert hermes_sock.process_name == "hermes"
    assert hermes_sock.unit_name == "hermes-gateway.service"
    assert hermes_sock.attribution_availability == "available"
    assert hermes_sock.classification == "known_expected_application"
    assert hermes_sock.severity == "info"
    assert hermes_sock.application_label == "Hermes Webapp (hermes-gateway.service)"
    assert hermes_sock.listener_active is True
    assert hermes_sock.firewall_permits_port is True
    assert hermes_sock.firewall_permitted_zones == ["FedoraWorkstation", "trusted"]
    assert hermes_sock.potential_interfaces == ["tailscale0", "wlp4s0"]
    assert hermes_sock.external_reachability_verified is False

    # Loopback listener -> loopback_only, firewall_permits_port False, potential_interfaces ["lo"]
    dns_sock = by_port[53]
    assert dns_sock.is_loopback_bind is True
    assert dns_sock.classification == "loopback_only"
    assert dns_sock.firewall_permits_port is False
    assert dns_sock.potential_interfaces == ["lo"]
    assert dns_sock.external_reachability_verified is False

    # Root-owned wildcard listener -> permission_limited attribution
    root_sock = by_port[8080]
    assert root_sock.owner_uid == 0
    assert root_sock.pid is None
    assert root_sock.attribution_availability == "permission_limited"
    assert root_sock.classification == "permission_limited_listener"
    assert root_sock.external_reachability_verified is False


@pytest.mark.asyncio
async def test_network_collector_degrades_when_nm_dns_firewall_unavailable_or_denied(tmp_path: Path) -> None:
    sys_net, proc_net, proc_root, addrs = _build_network_fixture(tmp_path)
    recorded: list[tuple[str, str, str]] = []
    client = ReadOnlyDbusClient(
        transport_fn=_make_full_dbus_transport(
            recorded,
            nm_fail=DbusCallResult(ok=False, availability="temporarily_unavailable", error_message="NM down"),
            dns_fail=DbusCallResult(
                ok=False, availability="temporarily_unavailable", error_message="resolved down"
            ),
            fw_fail=DbusCallResult(
                ok=False,
                availability="permission_limited",
                error_name="org.freedesktop.DBus.Error.AccessDenied",
                error_message="FirewallD denied",
            ),
        )
    )

    collector = NetworkCollector(
        dbus_client=client,
        sys_net_root=sys_net,
        proc_net_root=proc_net,
        proc_root=proc_root,
        net_if_addrs_fn=lambda: addrs,
        current_uid=1000,
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "degraded"
    assert snap.network_manager.availability == "temporarily_unavailable"
    assert snap.dns.availability == "temporarily_unavailable"
    assert snap.dns.service_available is False
    assert snap.firewall.availability == "permission_limited"
    assert snap.firewall.running is False
    assert snap.features["firewall"].availability == "permission_limited"
    # When FirewallD is unavailable/denied, non-loopback listener firewall_permits_port is None (unknown)
    hermes_sock = next(s for s in snap.listening_sockets if s.port == 9120)
    assert hermes_sock.firewall_permits_port is None
    assert hermes_sock.classification == "known_expected_application"


@pytest.mark.asyncio
async def test_network_collector_missing_interfaces_and_scheduler_compatibility(tmp_path: Path) -> None:
    recorded: list[tuple[str, str, str]] = []
    client = ReadOnlyDbusClient(transport_fn=_make_full_dbus_transport(recorded))
    collector = NetworkCollector(
        dbus_client=client,
        sys_net_root=tmp_path / "missing_sys_net",
        proc_net_root=tmp_path / "missing_proc_net",
        proc_root=tmp_path / "missing_proc",
        net_if_addrs_fn=dict,
        current_uid=1000,
    )

    scheduler = CollectorScheduler()
    scheduler.register(collector, interval_seconds=60.0)
    obs = await scheduler.collect_one("network")
    assert obs.snapshot is not None
    assert obs.capability.status == "available"
    assert obs.snapshot.interfaces == []
    assert obs.snapshot.features["interfaces"].availability == "not_detected"
    assert obs.freshness.stale is False
