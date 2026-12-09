"""Shared unprivileged read-only listening socket inventory, attribution, and classification.

Used by both `NetworkCollector` and `SecurityCollector` to guarantee identical canonical
socket, firewall-permission, potential-interface, and Hermes Webapp (`9120`) attribution
semantics without duplicating parsing logic.

Security guarantees:
- Reads ONLY `/proc/net/{tcp,tcp6,udp,udp6}` and readable current-UID `/proc/<pid>/{fd,comm,cgroup}`.
- NEVER reads `~/.hermes/config.yaml`, `/proc/<pid>/environ`, tokens, or secrets.
- Reports `attribution_availability = "permission_limited"` whenever a socket belongs to
  another UID or cannot be attributed unprivileged.
- Strictly separates listener existence, local FirewallD permission, potential interfaces,
  and externally verified reachability (`external_reachability_verified = False`).
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
from pathlib import Path

from fedora_intelligence.common.models_m1c import FeatureAvailability
from fedora_intelligence.common.models_m1c2 import (
    FirewallSummary,
    FirewallZoneInfo,
    ListenerClassification,
    ListeningSocketInfo,
    NetworkInterfaceInfo,
    SocketProtocol,
)

_SOCKET_INODE_RE = re.compile(r"^socket:\[(\d+)\]$")
_SERVICE_UNIT_RE = re.compile(r"/([^/]+\.(?:service|scope))$")

# Common FirewallD built-in service -> (proto, port) mappings for local policy matching.
_KNOWN_FIREWALLD_SERVICES: dict[str, tuple[tuple[str, int], ...]] = {
    "ssh": (("tcp", 22),),
    "http": (("tcp", 80),),
    "https": (("tcp", 443),),
    "cockpit": (("tcp", 9090),),
    "mdns": (("udp", 5353),),
    "dhcpv6-client": (("udp", 546),),
    "dns": (("tcp", 53), ("udp", 53)),
    "samba": (("tcp", 139), ("tcp", 445), ("udp", 137), ("udp", 138)),
}


def decode_proc_ipv4(hex_ip: str) -> str | None:
    """Decode little-endian 8-hex-char /proc/net/tcp IPv4 address."""
    if len(hex_ip) != 8:
        return None
    try:
        raw = int(hex_ip, 16)
        packed = struct.pack("<I", raw)
        return socket.inet_ntop(socket.AF_INET, packed)
    except (ValueError, OSError):
        return None


def decode_proc_ipv6(hex_ip: str) -> str | None:
    """Decode /proc/net/tcp6 32-hex-char IPv6 address (4 little-endian 32-bit words)."""
    if len(hex_ip) != 32:
        return None
    try:
        words = [int(hex_ip[i : i + 8], 16) for i in range(0, 32, 8)]
        packed = struct.pack("<4I", *words)
        return socket.inet_ntop(socket.AF_INET6, packed)
    except (ValueError, OSError):
        return None


def is_wildcard_address(addr: str) -> bool:
    return addr in {"0.0.0.0", "::"}


def is_loopback_address(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


def extract_unit_from_cgroup(cgroup_text: str | None) -> str | None:
    """Extract systemd service/scope unit name from /proc/<pid>/cgroup content."""
    if not cgroup_text:
        return None
    for line in cgroup_text.splitlines():
        parts = line.strip().split(":", 2)
        if len(parts) != 3:
            continue
        match = _SERVICE_UNIT_RE.search(parts[2])
        if match:
            return match.group(1)
    return None


def build_inode_process_map(proc_root: Path) -> dict[int, tuple[int, str | None, str | None]]:
    """Map socket inode -> (pid, comm, systemd_unit) using only unprivileged readable /proc/<pid>/fd."""
    mapping: dict[int, tuple[int, str | None, str | None]] = {}
    if not proc_root.is_dir():
        return mapping

    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return mapping

    for pid_dir in entries:
        if not pid_dir.name.isdigit():
            continue
        fd_dir = pid_dir / "fd"
        try:
            fd_entries = list(fd_dir.iterdir())
        except OSError:
            # Expected EACCES for other UIDs' processes — never escalate.
            continue

        pid = int(pid_dir.name)
        comm: str | None = None
        unit: str | None = None
        meta_loaded = False

        for fd_link in fd_entries:
            try:
                target = os.readlink(fd_link)
            except OSError:
                continue
            match = _SOCKET_INODE_RE.match(target)
            if not match:
                continue
            inode = int(match.group(1))
            if not meta_loaded:
                try:
                    comm = (pid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip() or None
                except OSError:
                    comm = None
                try:
                    cg = (pid_dir / "cgroup").read_text(encoding="utf-8", errors="replace")
                    unit = extract_unit_from_cgroup(cg)
                except OSError:
                    unit = None
                meta_loaded = True
            mapping[inode] = (pid, comm, unit)

    return mapping


def zone_permits_port(zone: FirewallZoneInfo, protocol: SocketProtocol, port: int) -> bool:
    """Check whether a FirewallD zone policy permits inbound traffic to `protocol:port`."""
    if (zone.target or "").upper() == "ACCEPT":
        return True

    base_proto = "tcp" if protocol.startswith("tcp") else "udp"

    for port_spec in zone.ports:
        if "/" not in port_spec:
            continue
        port_part, proto_part = port_spec.split("/", 1)
        if proto_part.lower() != base_proto:
            continue
        if "-" in port_part:
            start_s, end_s = port_part.split("-", 1)
            try:
                if int(start_s) <= port <= int(end_s):
                    return True
            except ValueError:
                continue
        else:
            try:
                if int(port_part) == port:
                    return True
            except ValueError:
                continue

    for svc in zone.services:
        for svc_proto, svc_port in _KNOWN_FIREWALLD_SERVICES.get(svc, ()):
            if svc_proto == base_proto and svc_port == port:
                return True

    return False


def _match_potential_interfaces(
    bind_address: str,
    interfaces: list[NetworkInterfaceInfo],
    firewall: FirewallSummary,
) -> list[str]:
    if is_loopback_address(bind_address):
        return ["lo"]

    if is_wildcard_address(bind_address):
        candidates: list[str] = []
        for iface in interfaces:
            if iface.name == "lo":
                continue
            has_ip = bool(iface.ipv4_addresses or iface.ipv6_addresses)
            if iface.oper_state in {"up", "unknown"} and (has_ip or iface.carrier is True):
                candidates.append(iface.name)
        if not candidates and firewall.running:
            for zone in firewall.active_zones:
                for ifname in zone.interfaces:
                    if ifname not in candidates and ifname != "lo":
                        candidates.append(ifname)
        return sorted(set(candidates))

    matched: list[str] = []
    for iface in interfaces:
        if bind_address in iface.ipv4_addresses or bind_address in iface.ipv6_addresses:
            matched.append(iface.name)
    return sorted(set(matched))


def collect_listening_sockets(
    *,
    proc_net_root: Path = Path("/proc/net"),
    proc_root: Path = Path("/proc"),
    interfaces: list[NetworkInterfaceInfo] | None = None,
    firewall: FirewallSummary | None = None,
    current_uid: int | None = None,
) -> tuple[list[ListeningSocketInfo], FeatureAvailability, str | None]:
    """Enumerate active listening TCP/UDP sockets with unprivileged attribution & classification."""
    uid_self = os.geteuid() if current_uid is None else current_uid
    iface_list = interfaces or []
    fw = firewall or FirewallSummary(availability="unknown", running=False)

    proto_files: tuple[tuple[SocketProtocol, str, str], ...] = (
        ("tcp", "tcp", "0A"),
        ("tcp6", "tcp6", "0A"),
        ("udp", "udp", "07"),
        ("udp6", "udp6", "07"),
    )

    raw_rows: list[tuple[SocketProtocol, str, int, int | None, int]] = []
    readable_tables = 0

    for proto, filename, listen_state in proto_files:
        table_path = proc_net_root / filename
        try:
            text = table_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        readable_tables += 1
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10:
                continue
            state_hex = parts[3].upper()
            if state_hex != listen_state:
                continue
            local_hex = parts[1]
            if ":" not in local_hex:
                continue
            ip_hex, port_hex = local_hex.split(":", 1)
            addr = decode_proc_ipv6(ip_hex) if proto.endswith("6") else decode_proc_ipv4(ip_hex)
            if addr is None:
                continue
            try:
                port = int(port_hex, 16)
                parsed_uid = int(parts[7])
                inode = int(parts[9])
            except ValueError:
                continue
            if port <= 0:
                continue
            raw_rows.append((proto, addr, port, parsed_uid, inode))

    if readable_tables == 0:
        return [], "not_detected", f"No readable socket tables found under {proc_net_root}"

    inode_map = build_inode_process_map(proc_root)
    listeners: list[ListeningSocketInfo] = []
    seen_keys: set[tuple[str, str, int, int | None]] = set()

    for proto, addr, port, owner_uid, inode in raw_rows:
        dedup_key = (proto, addr, port, owner_uid)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        wildcard = is_wildcard_address(addr)
        loopback = is_loopback_address(addr)

        pid: int | None = None
        proc_name: str | None = None
        unit_name: str | None = None
        attr_avail: FeatureAvailability

        if inode in inode_map:
            pid, proc_name, unit_name = inode_map[inode]
            attr_avail = "available"
        elif owner_uid is not None and owner_uid != uid_self:
            attr_avail = "permission_limited"
        else:
            attr_avail = "unknown"

        potential_ifaces = _match_potential_interfaces(addr, iface_list, fw)

        permitted_zones: list[str] = []
        fw_permits: bool | None
        if loopback:
            fw_permits = False
        elif fw.running and fw.availability == "available":
            for zone in fw.active_zones:
                zone_ifaces = set(zone.interfaces)
                if potential_ifaces and zone_ifaces and not (zone_ifaces & set(potential_ifaces)):
                    continue
                if zone_permits_port(zone, proto, port):
                    permitted_zones.append(zone.name)
            fw_permits = len(permitted_zones) > 0
        else:
            fw_permits = None

        classification: ListenerClassification
        app_label: str | None = None
        notes: list[str] = []

        is_hermes_webapp = (
            proto in ("tcp", "tcp6")
            and port == 9120
            and (unit_name == "hermes-gateway.service" or (proc_name == "hermes" and owner_uid == uid_self))
        )

        if is_hermes_webapp:
            classification = "known_expected_application"
            app_label = "Hermes Webapp (hermes-gateway.service)"
            notes.append(
                "Expected Hermes Webapp endpoint owned by current user under hermes-gateway.service; "
                "wildcard bind alone is informational and external internet reachability is not verified."
            )
        elif loopback:
            classification = "loopback_only"
        elif attr_avail == "permission_limited":
            classification = "permission_limited_listener"
            notes.append(f"Process attribution restricted for UID {owner_uid} under unprivileged execution.")
        else:
            classification = "unidentified_listener"

        listeners.append(
            ListeningSocketInfo(
                protocol=proto,
                bind_address=addr,
                port=port,
                is_wildcard_bind=wildcard,
                is_loopback_bind=loopback,
                owner_uid=owner_uid,
                pid=pid,
                process_name=proc_name,
                unit_name=unit_name,
                attribution_availability=attr_avail,
                listener_active=True,
                firewall_permits_port=fw_permits,
                firewall_permitted_zones=sorted(set(permitted_zones)),
                potential_interfaces=potential_ifaces,
                external_reachability_verified=False,
                classification=classification,
                severity="info",
                application_label=app_label,
                notes=notes,
            )
        )

    listeners.sort(key=lambda s: (s.protocol, s.port, s.bind_address))
    return listeners, "available", None
