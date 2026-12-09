"""Shared unprivileged read-only listening socket inventory, attribution, and classification.

Used by both `NetworkCollector` and `SecurityCollector` to guarantee identical canonical
socket, firewall-permission, potential-interface, Hermes Webapp (`9120`), and strictly
verified `gvfsd-wsdd` attribution semantics without duplicating parsing logic.

Security guarantees:
- Reads ONLY `/proc/net/{tcp,tcp6,udp,udp6}`, `/proc/sys/net/ipv4/ip_local_port_range`,
  and readable current-UID `/proc/<pid>/{fd,comm,cgroup,exe,cmdline,status,stat}`.
- NEVER reads `~/.hermes/config.yaml`, `/proc/<pid>/environ`, tokens, or secrets.
- NEVER logs or forwards raw process command lines in notes or findings.
- Reports `attribution_availability = "permission_limited"` whenever a socket belongs to
  another UID or cannot be attributed unprivileged.
- Strictly separates listener existence, local FirewallD permission, potential interfaces,
  and externally verified reachability (`external_reachability_verified = False`).
- Fails closed to `unidentified_listener` whenever multi-factor `gvfsd-wsdd` identity
  evidence or the kernel ephemeral port range is missing, inaccessible, or inconsistent.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct
from dataclasses import dataclass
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

# Multi-factor identity constants for GNOME's gvfsd-wsdd helper.
# Note: /proc/<pid>/comm is self-modifiable via prctl(PR_SET_NAME) and gvfs-daemon.service
# is a multi-process umbrella unit; neither may authorize a match independently.
_GVFS_DAEMON_UNIT = "gvfs-daemon.service"
_GVFSD_WSDD_PARENT_EXE = "/usr/libexec/gvfsd-wsdd"
_WSDD_SCRIPT_PATH = "/usr/bin/wsdd"
_WSDD_DISCOVERY_PORT = 3702
_WSDD_IPV4_MULTICAST = ipaddress.IPv4Address("239.255.255.250")
_WSDD_IPV6_MULTICAST = ipaddress.IPv6Address("ff02::c")
_CGNAT_IPV4_NET = ipaddress.IPv4Network("100.64.0.0/10")
_SYSTEM_PYTHON3_EXE_RE = re.compile(r"^/usr/bin/python3(?:\.\d+)?$")
_PYTHON3_BASENAME_RE = re.compile(r"^python3(?:\.\d+)?$")
_SAFE_SOCKET_BASENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_WSDD_ALLOWED_CLIENT_FLAGS: frozenset[str] = frozenset(
    {
        "--no-host",
        "--discovery",
        "--no-http",
        "--ipv4only",
        "--ipv6only",
        "-4",
        "-6",
        "-s",
        "--shortlog",
        "-v",
        "--verbose",
    }
)


@dataclass(frozen=True)
class ProcessIdentityEvidence:
    """Unprivileged read-only /proc/<pid> snapshot used for strict multi-factor matching."""

    pid: int
    comm: str | None
    unit_name: str | None
    exe_path: str | None
    cmdline_argv: tuple[str, ...] | None
    real_uid: int | None
    effective_uid: int | None
    ppid: int | None
    parent_exe_path: str | None
    parent_unit_name: str | None
    parent_real_uid: int | None
    parent_effective_uid: int | None
    inode_confirmed: bool
    consistent: bool
    failure_reason: str | None = None


def read_ephemeral_port_range(path: Path) -> tuple[int, int] | None:
    """Read and validate kernel ephemeral port range from ip_local_port_range.

    Conservative policy: if the file is unreadable, missing, or malformed, return None so
    ephemeral wildcard UDP classification fails closed to `unidentified_listener`.
    """
    try:
        raw = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    parts = raw.split()
    if len(parts) != 2:
        return None
    try:
        low = int(parts[0], 10)
        high = int(parts[1], 10)
    except ValueError:
        return None
    if low < 1024 or high > 65535 or low > high:
        return None
    return (low, high)


def _parse_proc_status_uid_ppid(status_text: str) -> tuple[int | None, int | None, int | None]:
    """Extract (real_uid, effective_uid, ppid) from /proc/<pid>/status content."""
    real_uid: int | None = None
    effective_uid: int | None = None
    ppid: int | None = None
    for line in status_text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 3:
                try:
                    real_uid = int(parts[1], 10)
                    effective_uid = int(parts[2], 10)
                except ValueError:
                    real_uid = None
                    effective_uid = None
        elif line.startswith("PPid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    ppid = int(parts[1], 10)
                except ValueError:
                    ppid = None
    return real_uid, effective_uid, ppid


def _read_proc_stat_starttime(pid_dir: Path) -> str | None:
    """Extract field 22 (starttime) from /proc/<pid>/stat if present, for race detection."""
    stat_path = pid_dir / "stat"
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    close_paren = raw.rfind(")")
    if close_paren < 0:
        return None
    after = raw[close_paren + 1 :].split()
    # Field 3 (state) is after[0], so field 22 (starttime) is after[19].
    if len(after) <= 19:
        return None
    return after[19]


def _pid_owns_socket_inode(pid_dir: Path, expected_inode: int) -> tuple[bool, str | None]:
    """Verify that /proc/<pid>/fd still contains `socket:[expected_inode]`."""
    fd_dir = pid_dir / "fd"
    try:
        fd_entries = list(fd_dir.iterdir())
    except PermissionError:
        return False, "permission_denied"
    except FileNotFoundError:
        return False, "pid_disappeared"
    except OSError:
        return False, "fd_unreadable"

    expected_target = f"socket:[{expected_inode}]"
    for fd_link in fd_entries:
        try:
            if os.readlink(fd_link) == expected_target:
                return True, None
        except OSError:
            continue
    return False, "inode_no_longer_owned"


def inspect_process_identity(
    proc_root: Path,
    pid: int,
    *,
    expected_inode: int,
    expected_comm: str | None,
    expected_unit: str | None,
) -> ProcessIdentityEvidence:
    """Collect and consistency-check multi-factor /proc/<pid> identity evidence.

    Performs a post-read verification of socket inode ownership, comm, cgroup unit, exe,
    and optional /proc/<pid>/stat starttime to fail closed on PID disappearance or reuse.
    """
    pid_dir = proc_root / str(pid)

    def _failed(reason: str, *, comm: str | None = None, unit: str | None = None) -> ProcessIdentityEvidence:
        return ProcessIdentityEvidence(
            pid=pid,
            comm=comm,
            unit_name=unit,
            exe_path=None,
            cmdline_argv=None,
            real_uid=None,
            effective_uid=None,
            ppid=None,
            parent_exe_path=None,
            parent_unit_name=None,
            parent_real_uid=None,
            parent_effective_uid=None,
            inode_confirmed=False,
            consistent=False,
            failure_reason=reason,
        )

    if not pid_dir.is_dir():
        return _failed("pid_disappeared")

    starttime_before = _read_proc_stat_starttime(pid_dir)

    try:
        comm = (pid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip() or None
    except PermissionError:
        return _failed("permission_denied")
    except FileNotFoundError:
        return _failed("pid_disappeared")
    except OSError:
        return _failed("comm_unreadable")

    try:
        cg_text = (pid_dir / "cgroup").read_text(encoding="utf-8", errors="replace")
        unit_name = extract_unit_from_cgroup(cg_text)
    except PermissionError:
        return _failed("permission_denied", comm=comm)
    except FileNotFoundError:
        return _failed("pid_disappeared", comm=comm)
    except OSError:
        return _failed("cgroup_unreadable", comm=comm)

    if expected_comm is not None and comm != expected_comm:
        return _failed("inconsistent_identity", comm=comm, unit=unit_name)
    if expected_unit is not None and unit_name != expected_unit:
        return _failed("inconsistent_identity", comm=comm, unit=unit_name)

    try:
        status_text = (pid_dir / "status").read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        return _failed("permission_denied", comm=comm, unit=unit_name)
    except FileNotFoundError:
        return _failed("pid_disappeared", comm=comm, unit=unit_name)
    except OSError:
        return _failed("status_unreadable", comm=comm, unit=unit_name)
    real_uid, effective_uid, ppid = _parse_proc_status_uid_ppid(status_text)

    try:
        exe_path = os.readlink(pid_dir / "exe")
    except PermissionError:
        return _failed("permission_denied", comm=comm, unit=unit_name)
    except FileNotFoundError:
        return _failed("exe_missing", comm=comm, unit=unit_name)
    except OSError:
        return _failed("exe_unreadable", comm=comm, unit=unit_name)

    try:
        cmdline_raw = (pid_dir / "cmdline").read_bytes()
    except PermissionError:
        return _failed("permission_denied", comm=comm, unit=unit_name)
    except FileNotFoundError:
        return _failed("cmdline_missing", comm=comm, unit=unit_name)
    except OSError:
        return _failed("cmdline_unreadable", comm=comm, unit=unit_name)
    argv_parts = [part.decode("utf-8", errors="replace") for part in cmdline_raw.split(b"\x00")]
    while argv_parts and argv_parts[-1] == "":
        argv_parts.pop()
    cmdline_argv = tuple(argv_parts) if argv_parts else None

    parent_exe_path: str | None = None
    parent_unit_name: str | None = None
    parent_real_uid: int | None = None
    parent_effective_uid: int | None = None
    if ppid is not None and ppid >= 1 and ppid != pid:
        parent_dir = proc_root / str(ppid)
        try:
            parent_exe_path = os.readlink(parent_dir / "exe")
        except OSError:
            parent_exe_path = None
        try:
            parent_status = (parent_dir / "status").read_text(encoding="utf-8", errors="replace")
            parent_real_uid, parent_effective_uid, _ = _parse_proc_status_uid_ppid(parent_status)
        except OSError:
            parent_real_uid = None
            parent_effective_uid = None
        try:
            parent_cg = (parent_dir / "cgroup").read_text(encoding="utf-8", errors="replace")
            parent_unit_name = extract_unit_from_cgroup(parent_cg)
        except OSError:
            parent_unit_name = None

    # Post-inspection consistency checks to fail closed on PID exit or PID recycling races.
    inode_ok, inode_err = _pid_owns_socket_inode(pid_dir, expected_inode)
    if not inode_ok:
        return _failed(inode_err or "inode_no_longer_owned", comm=comm, unit=unit_name)

    try:
        comm_after = (pid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip() or None
        cg_after = (pid_dir / "cgroup").read_text(encoding="utf-8", errors="replace")
        unit_after = extract_unit_from_cgroup(cg_after)
        exe_after = os.readlink(pid_dir / "exe")
    except OSError:
        return _failed("pid_disappeared", comm=comm, unit=unit_name)

    starttime_after = _read_proc_stat_starttime(pid_dir)
    if (
        comm_after != comm
        or unit_after != unit_name
        or exe_after != exe_path
        or (starttime_before is not None and starttime_after != starttime_before)
    ):
        return _failed("inconsistent_identity", comm=comm, unit=unit_name)

    return ProcessIdentityEvidence(
        pid=pid,
        comm=comm,
        unit_name=unit_name,
        exe_path=exe_path,
        cmdline_argv=cmdline_argv,
        real_uid=real_uid,
        effective_uid=effective_uid,
        ppid=ppid,
        parent_exe_path=parent_exe_path,
        parent_unit_name=parent_unit_name,
        parent_real_uid=parent_real_uid,
        parent_effective_uid=parent_effective_uid,
        inode_confirmed=True,
        consistent=True,
        failure_reason=None,
    )


def _is_valid_gvfsd_wsdd_cmdline(argv: tuple[str, ...], uid_self: int) -> bool:
    """Validate that cmdline matches GNOME gvfsd-wsdd's non-host discovery client invocation."""
    if len(argv) < 6:
        return False

    interp = argv[0]
    if "/" in interp:
        if not _SYSTEM_PYTHON3_EXE_RE.fullmatch(interp):
            return False
    elif not _PYTHON3_BASENAME_RE.fullmatch(interp):
        return False

    if argv[1] != _WSDD_SCRIPT_PATH:
        return False

    seen_no_host = False
    seen_discovery = False
    seen_listen = False
    expected_listen_prefix = f"/run/user/{uid_self}/gvfsd/"

    idx = 2
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--listen":
            if seen_listen or idx + 1 >= len(argv):
                return False
            listen_path = argv[idx + 1]
            if not listen_path.startswith(expected_listen_prefix):
                return False
            sock_name = listen_path[len(expected_listen_prefix) :]
            if not sock_name or "/" in sock_name or sock_name in {".", ".."}:
                return False
            if not _SAFE_SOCKET_BASENAME_RE.fullmatch(sock_name):
                return False
            seen_listen = True
            idx += 2
            continue

        if arg not in _WSDD_ALLOWED_CLIENT_FLAGS:
            return False
        if arg == "--no-host":
            seen_no_host = True
        elif arg == "--discovery":
            seen_discovery = True
        idx += 1

    return seen_no_host and seen_discovery and seen_listen


def _is_valid_wsdd_discovery_address(protocol: SocketProtocol, bind_address: str) -> bool:
    """Validate non-wildcard WS-Discovery (UDP 3702) address characteristics.

    Accepts only:
    - Exact WS-Discovery multicast groups (`239.255.255.250` for IPv4, `ff02::c` for IPv6).
    - Non-wildcard, non-loopback local-scope unicast interface addresses (RFC1918 private,
      link-local, IPv6 ULA, or RFC6598 CGNAT/Tailscale `100.64.0.0/10`).
    Explicitly rejects wildcard (`0.0.0.0`, `::`), loopback, unspecified, arbitrary multicast,
    and globally routable public unicast binds.
    """
    if is_wildcard_address(bind_address) or is_loopback_address(bind_address):
        return False
    try:
        ip = ipaddress.ip_address(bind_address)
    except ValueError:
        return False

    if protocol == "udp":
        if not isinstance(ip, ipaddress.IPv4Address):
            return False
        if ip == _WSDD_IPV4_MULTICAST:
            return True
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback:
            return False
        return ip.is_private or ip.is_link_local or (ip in _CGNAT_IPV4_NET)

    if protocol == "udp6":
        if not isinstance(ip, ipaddress.IPv6Address) or ip.ipv4_mapped is not None:
            return False
        if ip == _WSDD_IPV6_MULTICAST:
            return True
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback:
            return False
        return ip.is_link_local or ip.is_private

    return False


def is_valid_gvfsd_wsdd_endpoint(
    protocol: SocketProtocol,
    bind_address: str,
    port: int,
    *,
    is_wildcard: bool,
    is_loopback: bool,
    ephemeral_port_range: tuple[int, int] | None,
) -> tuple[bool, str]:
    """Validate protocol, address, and port bounds for a legitimate gvfsd-wsdd listener."""
    if protocol not in ("udp", "udp6"):
        return False, "protocol_not_udp"
    if is_loopback:
        return False, "loopback_not_applicable"

    if is_wildcard:
        if port == _WSDD_DISCOVERY_PORT:
            return False, "wildcard_port_3702_disallowed"
        if ephemeral_port_range is None:
            return False, "ephemeral_port_range_unavailable"
        low, high = ephemeral_port_range
        if low <= port <= high:
            return True, "ephemeral_wildcard_udp"
        return False, "port_outside_ephemeral_range"

    if port == _WSDD_DISCOVERY_PORT:
        if _is_valid_wsdd_discovery_address(protocol, bind_address):
            return True, "discovery_port_3702"
        return False, "port_3702_address_policy_mismatch"

    return False, "port_not_permitted"


def verify_gvfsd_wsdd_identity(
    evidence: ProcessIdentityEvidence,
    *,
    owner_uid: int | None,
    uid_self: int,
) -> tuple[bool, str | None]:
    """Strictly verify all independent factors required for GNOME gvfsd-wsdd identity.

    No single attribute (comm, systemd unit, UID, exe, or cmdline) can authorize a match.
    """
    if owner_uid is None or owner_uid != uid_self:
        return False, "uid_mismatch"
    if not evidence.consistent or not evidence.inode_confirmed or evidence.failure_reason is not None:
        return False, evidence.failure_reason or "inconsistent_identity"
    if evidence.real_uid != uid_self or evidence.effective_uid != uid_self:
        return False, "process_uid_mismatch"
    if evidence.unit_name != _GVFS_DAEMON_UNIT:
        return False, "unit_mismatch"
    if evidence.comm != "wsdd":
        return False, "comm_mismatch"
    if evidence.exe_path is None or evidence.exe_path.endswith(" (deleted)"):
        return False, "exe_invalid"
    if not _SYSTEM_PYTHON3_EXE_RE.fullmatch(evidence.exe_path):
        return False, "exe_mismatch"
    if evidence.cmdline_argv is None or not _is_valid_gvfsd_wsdd_cmdline(evidence.cmdline_argv, uid_self):
        return False, "cmdline_mismatch"
    if evidence.ppid is None or evidence.ppid < 1 or evidence.ppid == evidence.pid:
        return False, "parent_missing"
    if evidence.parent_exe_path != _GVFSD_WSDD_PARENT_EXE:
        return False, "parent_exe_mismatch"
    if evidence.parent_real_uid != uid_self or evidence.parent_effective_uid != uid_self:
        return False, "parent_uid_mismatch"
    if evidence.parent_unit_name != _GVFS_DAEMON_UNIT:
        return False, "parent_unit_mismatch"
    return True, None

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
    ephemeral_port_range_path: Path | None = None,
) -> tuple[list[ListeningSocketInfo], FeatureAvailability, str | None]:
    """Enumerate active listening TCP/UDP sockets with unprivileged attribution & classification."""
    uid_self = os.geteuid() if current_uid is None else current_uid
    iface_list = interfaces or []
    fw = firewall or FirewallSummary(availability="unknown", running=False)
    range_path = ephemeral_port_range_path or (proc_root / "sys" / "net" / "ipv4" / "ip_local_port_range")
    ephemeral_port_range = read_ephemeral_port_range(range_path)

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

        # Strict multi-factor gvfsd-wsdd check: only evaluated when current-UID UDP/UDP6
        # process attribution is available; never lets comm or gvfs-daemon.service match alone.
        is_gvfsd_wsdd = False
        wsdd_match_mode: str | None = None
        wsdd_reject_reason: str | None = None
        is_wsdd_candidate = (
            proto in ("udp", "udp6")
            and not loopback
            and owner_uid == uid_self
            and (unit_name == _GVFS_DAEMON_UNIT or proc_name == "wsdd")
        )
        if is_wsdd_candidate:
            endpoint_ok, endpoint_reason = is_valid_gvfsd_wsdd_endpoint(
                proto,
                addr,
                port,
                is_wildcard=wildcard,
                is_loopback=loopback,
                ephemeral_port_range=ephemeral_port_range,
            )
            if not endpoint_ok:
                wsdd_reject_reason = endpoint_reason
            elif pid is None or attr_avail != "available":
                wsdd_reject_reason = "attribution_unavailable"
            else:
                evidence = inspect_process_identity(
                    proc_root,
                    pid,
                    expected_inode=inode,
                    expected_comm=proc_name,
                    expected_unit=unit_name,
                )
                id_ok, id_reason = verify_gvfsd_wsdd_identity(
                    evidence,
                    owner_uid=owner_uid,
                    uid_self=uid_self,
                )
                if id_ok:
                    is_gvfsd_wsdd = True
                    wsdd_match_mode = endpoint_reason
                else:
                    wsdd_reject_reason = id_reason

        if is_hermes_webapp:
            classification = "known_expected_application"
            app_label = "Hermes Webapp (hermes-gateway.service)"
            notes.append(
                "Expected Hermes Webapp endpoint owned by current user under hermes-gateway.service; "
                "wildcard bind alone is informational and external internet reachability is not verified."
            )
        elif is_gvfsd_wsdd:
            classification = "known_expected_application"
            app_label = "SMB/WS-Discovery helper (gvfsd-wsdd)"
            if wsdd_match_mode == "ephemeral_wildcard_udp" and ephemeral_port_range is not None:
                low_p, high_p = ephemeral_port_range
                notes.append(
                    "Verified GNOME gvfsd-wsdd discovery client ephemeral wildcard UDP listener "
                    f"(port within kernel ephemeral range {low_p}-{high_p}); "
                    "external internet reachability is not verified."
                )
            else:
                notes.append(
                    "Verified GNOME gvfsd-wsdd non-wildcard WS-Discovery UDP port 3702 listener; "
                    "external internet reachability is not verified."
                )
        elif loopback:
            classification = "loopback_only"
        elif attr_avail == "permission_limited":
            classification = "permission_limited_listener"
            notes.append(f"Process attribution restricted for UID {owner_uid} under unprivileged execution.")
        else:
            classification = "unidentified_listener"
            if wsdd_reject_reason is not None:
                notes.append(
                    f"Strict gvfsd-wsdd identity/policy verification did not pass ({wsdd_reject_reason}); "
                    "classified conservatively as unidentified."
                )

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
