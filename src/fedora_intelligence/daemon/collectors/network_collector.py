"""Read-only M1-C2 NetworkCollector: interfaces, NetworkManager, resolved DNS, FirewallD, sockets.

Security & interpretation guarantees:
- Strictly read-only via `/sys/class/net`, `/proc/net`, `psutil.net_if_addrs`, and
  `ReadOnlyDbusClient` allowlisted queries.
- NEVER accesses Wi-Fi passwords, PSKs, NM connection secrets, or `~/.hermes/config.yaml`.
- NEVER transmits DNS probes, port scans, or external reachability checks.
- Strictly separates listener existence, local FirewallD permission, potential interfaces,
  and externally verified reachability (`external_reachability_verified = False`).
- Recognizes Hermes Webapp on TCP 9120 (`hermes-gateway.service`) and strictly verified
  GNOME `gvfsd-wsdd` UDP/UDP6 listeners (multi-factor identity + kernel ephemeral port
  range or non-wildcard discovery port 3702) as `known_expected_application` with
  `severity = "info"` (never lowering unrelated wildcard listeners).
"""

from __future__ import annotations

import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psutil  # type: ignore[import-untyped]

from fedora_intelligence.common.models import CollectorCapability, utc_now
from fedora_intelligence.common.models_m1c import (
    FeatureAvailability,
    FeatureCapability,
    summarize_feature_capabilities,
)
from fedora_intelligence.common.models_m1c2 import (
    ActiveConnectionInfo,
    DnsServerInfo,
    DnsSummary,
    FirewallSummary,
    FirewallZoneInfo,
    NetworkInterfaceInfo,
    NetworkManagerSummary,
    NetworkSnapshot,
)
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.collectors.dbus_client import ReadOnlyDbusClient
from fedora_intelligence.daemon.collectors.socket_inventory import collect_listening_sockets

_NM_STATE_MAP: dict[int, str] = {
    0: "unknown",
    10: "asleep",
    20: "disconnected",
    30: "disconnecting",
    40: "connecting",
    50: "connected_local",
    60: "connected_site",
    70: "connected_global",
}

_NM_CONNECTIVITY_MAP: dict[int, str] = {
    0: "unknown",
    1: "none",
    2: "portal",
    3: "limited",
    4: "full",
}

_NM_ACTIVE_CONN_STATE_MAP: dict[int, str] = {
    0: "unknown",
    1: "activating",
    2: "activated",
    3: "deactivating",
    4: "deactivated",
}

_IFF_FLAGS: tuple[tuple[int, str], ...] = (
    (0x1, "UP"),
    (0x2, "BROADCAST"),
    (0x8, "LOOPBACK"),
    (0x10, "POINTOPOINT"),
    (0x40, "RUNNING"),
    (0x100, "PROMISC"),
    (0x1000, "MULTICAST"),
)


def _read_text(path: Path) -> str | None:
    try:
        val = path.read_text(encoding="utf-8", errors="replace").strip()
        return val if val else None
    except OSError:
        return None


def _parse_int(raw: str | None) -> int | None:
    if raw is None:
        return None
    try:
        return int(raw, 0)
    except ValueError:
        return None


def _decode_flags(flags_val: int | None) -> list[str]:
    if flags_val is None or flags_val < 0:
        return []
    return [name for mask, name in _IFF_FLAGS if flags_val & mask]


def _infer_interface_type(iface_dir: Path, name: str) -> str:
    if name == "lo":
        return "loopback"
    if (iface_dir / "wireless").is_dir() or (iface_dir / "phy80211").exists():
        return "wifi"
    if name.startswith("tailscale"):
        return "tailscale_tun"
    if name.startswith(("tun", "tap", "wg")):
        return "tunnel"
    if name.startswith(("br", "virbr", "docker", "podman")):
        return "bridge"
    if name.startswith("veth"):
        return "veth"
    arp_type = _parse_int(_read_text(iface_dir / "type"))
    if arp_type == 1:
        return "ethernet"
    if arp_type == 65534:
        return "tunnel"
    return "other"


class NetworkCollector(BaseCollector[NetworkSnapshot]):
    """Read-only network interface, NetworkManager, DNS, FirewallD, and listener collector."""

    name = "network"

    def __init__(
        self,
        *,
        dbus_client: ReadOnlyDbusClient | None = None,
        sys_net_root: Path = Path("/sys/class/net"),
        proc_net_root: Path = Path("/proc/net"),
        proc_root: Path = Path("/proc"),
        net_if_addrs_fn: Callable[[], dict[str, list[Any]]] | None = None,
        current_uid: int | None = None,
    ) -> None:
        self._dbus = dbus_client or ReadOnlyDbusClient()
        self._sys_net_root = sys_net_root
        self._proc_net_root = proc_net_root
        self._proc_root = proc_root
        self._net_if_addrs_fn = net_if_addrs_fn or psutil.net_if_addrs
        self._current_uid = current_uid

    async def collect(self) -> tuple[NetworkSnapshot | None, CollectorCapability]:
        now = utc_now()
        features: dict[str, FeatureCapability] = {}

        interfaces, ifindex_map, iface_feat = self._collect_interfaces()
        features["interfaces"] = iface_feat

        nm_summary, nm_feat = await self._collect_network_manager()
        features["network_manager"] = nm_feat

        dns_summary, dns_feat = await self._collect_dns(ifindex_map)
        features["dns"] = dns_feat

        firewall_summary, fw_feat = await self._collect_firewall()
        features["firewall"] = fw_feat

        listeners, sock_avail, sock_reason = collect_listening_sockets(
            proc_net_root=self._proc_net_root,
            proc_root=self._proc_root,
            interfaces=interfaces,
            firewall=firewall_summary,
            current_uid=self._current_uid,
        )
        features["listening_sockets"] = FeatureCapability(
            feature="listening_sockets",
            availability=sock_avail,
            reason=sock_reason,
            source=str(self._proc_net_root),
        )

        any_core = any(
            f.availability == "available"
            for f in (iface_feat, nm_feat, dns_feat, fw_feat, features["listening_sockets"])
        )
        if not any_core:
            avail_f, unavail_f, missing_p = summarize_feature_capabilities(features)
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="No network interfaces, NetworkManager, DNS, FirewallD, or socket tables readable",
                available_features=avail_f,
                unavailable_features=unavail_f,
                missing_permissions=missing_p,
                last_checked_at=now,
            )

        snapshot = NetworkSnapshot(
            collected_at=now,
            interfaces=interfaces,
            network_manager=nm_summary,
            dns=dns_summary,
            firewall=firewall_summary,
            listening_sockets=listeners,
            features=features,
        )

        degraded_parts: list[str] = []
        for key in ("network_manager", "dns", "firewall"):
            avail = features[key].availability
            if avail not in ("available", "not_detected"):
                degraded_parts.append(f"{key}:{avail}")

        avail_f, unavail_f, missing_p = summarize_feature_capabilities(features)
        return snapshot, CollectorCapability(
            collector=self.name,
            status="degraded" if degraded_parts else "available",
            reason=(
                f"Optional network platform services degraded ({', '.join(degraded_parts)})"
                if degraded_parts
                else None
            ),
            available_features=avail_f,
            unavailable_features=unavail_f,
            missing_permissions=missing_p,
            last_checked_at=now,
        )

    def _collect_interfaces(
        self,
    ) -> tuple[list[NetworkInterfaceInfo], dict[int, str], FeatureCapability]:
        interfaces: list[NetworkInterfaceInfo] = []
        ifindex_map: dict[int, str] = {}

        if not self._sys_net_root.is_dir():
            return (
                interfaces,
                ifindex_map,
                FeatureCapability(
                    feature="interfaces",
                    availability="not_detected",
                    reason="sysfs net directory not present",
                    source=str(self._sys_net_root),
                ),
            )

        try:
            addrs_by_iface = self._net_if_addrs_fn()
        except Exception:  # noqa: BLE001
            addrs_by_iface = {}

        for entry in sorted(self._sys_net_root.iterdir(), key=lambda p: p.name):
            if not entry.is_dir():
                continue
            name = entry.name
            ifindex = _parse_int(_read_text(entry / "ifindex"))
            if ifindex is not None:
                ifindex_map[ifindex] = name

            oper_state = (_read_text(entry / "operstate") or "unknown").lower()
            flags_raw = _parse_int(_read_text(entry / "flags"))
            flags = _decode_flags(flags_raw)
            admin_state = "up" if "UP" in flags else ("down" if flags_raw is not None else None)
            mac = _read_text(entry / "address")
            if mac == "00:00:00:00:00:00":
                mac = None
            mtu = _parse_int(_read_text(entry / "mtu"))
            if mtu is not None and mtu < 0:
                mtu = None
            speed = _parse_int(_read_text(entry / "speed"))
            if speed is not None and speed < 0:
                speed = None
            carrier_raw = _parse_int(_read_text(entry / "carrier"))
            carrier = bool(carrier_raw) if carrier_raw in (0, 1) else None

            stats_dir = entry / "statistics"
            rx_bytes = _parse_int(_read_text(stats_dir / "rx_bytes"))
            tx_bytes = _parse_int(_read_text(stats_dir / "tx_bytes"))
            rx_packets = _parse_int(_read_text(stats_dir / "rx_packets"))
            tx_packets = _parse_int(_read_text(stats_dir / "tx_packets"))
            rx_errors = _parse_int(_read_text(stats_dir / "rx_errors"))
            tx_errors = _parse_int(_read_text(stats_dir / "tx_errors"))
            rx_dropped = _parse_int(_read_text(stats_dir / "rx_dropped"))
            tx_dropped = _parse_int(_read_text(stats_dir / "tx_dropped"))

            ipv4_addrs: list[str] = []
            ipv6_addrs: list[str] = []
            for addr_obj in addrs_by_iface.get(name, []):
                fam = getattr(addr_obj, "family", None)
                addr_str = str(getattr(addr_obj, "address", "") or "")
                if not addr_str:
                    continue
                # Strip IPv6 zone suffix (e.g. fe80::1%wlp4s0 -> fe80::1)
                clean_addr = addr_str.split("%", 1)[0]
                if fam == socket.AF_INET and clean_addr not in ipv4_addrs:
                    ipv4_addrs.append(clean_addr)
                elif fam == socket.AF_INET6 and clean_addr not in ipv6_addrs:
                    ipv6_addrs.append(clean_addr)

            interfaces.append(
                NetworkInterfaceInfo(
                    name=name,
                    interface_type=_infer_interface_type(entry, name),
                    oper_state=oper_state,
                    admin_state=admin_state,
                    mac_address=mac,
                    mtu=mtu,
                    speed_mbps=speed,
                    carrier=carrier,
                    flags=flags,
                    ipv4_addresses=ipv4_addrs,
                    ipv6_addresses=ipv6_addrs,
                    rx_bytes=rx_bytes if rx_bytes is not None and rx_bytes >= 0 else None,
                    tx_bytes=tx_bytes if tx_bytes is not None and tx_bytes >= 0 else None,
                    rx_packets=rx_packets if rx_packets is not None and rx_packets >= 0 else None,
                    tx_packets=tx_packets if tx_packets is not None and tx_packets >= 0 else None,
                    rx_errors=rx_errors if rx_errors is not None and rx_errors >= 0 else None,
                    tx_errors=tx_errors if tx_errors is not None and tx_errors >= 0 else None,
                    rx_dropped=rx_dropped if rx_dropped is not None and rx_dropped >= 0 else None,
                    tx_dropped=tx_dropped if tx_dropped is not None and tx_dropped >= 0 else None,
                )
            )

        return (
            interfaces,
            ifindex_map,
            FeatureCapability(
                feature="interfaces",
                availability="available" if interfaces else "not_detected",
                reason=None if interfaces else "No network interfaces detected",
                source=str(self._sys_net_root),
            ),
        )

    async def _collect_network_manager(self) -> tuple[NetworkManagerSummary, FeatureCapability]:
        res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.NetworkManager",
            object_path="/org/freedesktop/NetworkManager",
            interface="org.freedesktop.DBus.Properties",
            member="GetAll",
            signature="s",
            body=["org.freedesktop.NetworkManager"],
        )
        if not res.ok or not isinstance(res.value, dict):
            avail: FeatureAvailability = res.availability if not res.ok else "unknown"
            return (
                NetworkManagerSummary(availability=avail, reason=res.error_message),
                FeatureCapability(
                    feature="network_manager",
                    availability=avail,
                    reason=res.error_message,
                    source="org.freedesktop.NetworkManager",
                ),
            )

        props = res.value
        state_code = props.get("State")
        conn_code = props.get("Connectivity")
        nm_state = _NM_STATE_MAP.get(state_code, "unknown") if isinstance(state_code, int) else None
        nm_conn = _NM_CONNECTIVITY_MAP.get(conn_code, "unknown") if isinstance(conn_code, int) else None
        wireless_enabled = (
            bool(props["WirelessEnabled"]) if isinstance(props.get("WirelessEnabled"), bool) else None
        )

        # Map NM device object paths -> interface names (bounded to active devices)
        dev_iface_map: dict[str, str] = {}
        raw_devices = props.get("Devices")
        device_paths = raw_devices if isinstance(raw_devices, list) else []
        for dev_path in device_paths[:32]:
            if not isinstance(dev_path, str) or not dev_path.startswith(
                "/org/freedesktop/NetworkManager/Devices/"
            ):
                continue
            dev_res = await self._dbus.call(
                bus="system",
                service="org.freedesktop.NetworkManager",
                object_path=dev_path,
                interface="org.freedesktop.DBus.Properties",
                member="GetAll",
                signature="s",
                body=["org.freedesktop.NetworkManager.Device"],
            )
            if dev_res.ok and isinstance(dev_res.value, dict):
                ifname = dev_res.value.get("Interface")
                if isinstance(ifname, str) and ifname:
                    dev_iface_map[dev_path] = ifname

        active_conns: list[ActiveConnectionInfo] = []
        tailscale_present = False
        vpn_present = False

        raw_ac = props.get("ActiveConnections")
        ac_paths = raw_ac if isinstance(raw_ac, list) else []
        for ac_path in ac_paths[:32]:
            if not isinstance(ac_path, str) or not ac_path.startswith(
                "/org/freedesktop/NetworkManager/ActiveConnection/"
            ):
                continue
            ac_res = await self._dbus.call(
                bus="system",
                service="org.freedesktop.NetworkManager",
                object_path=ac_path,
                interface="org.freedesktop.DBus.Properties",
                member="GetAll",
                signature="s",
                body=["org.freedesktop.NetworkManager.Connection.Active"],
            )
            if not ac_res.ok or not isinstance(ac_res.value, dict):
                continue
            ap = ac_res.value
            conn_id = str(ap.get("Id") or "")
            conn_type = str(ap.get("Type") or "unknown")
            ac_state_code = ap.get("State")
            ac_state = (
                _NM_ACTIVE_CONN_STATE_MAP.get(ac_state_code, "unknown")
                if isinstance(ac_state_code, int)
                else "unknown"
            )
            ac_devs_val = ap.get("Devices")
            ac_devs: list[Any] = ac_devs_val if isinstance(ac_devs_val, list) else []
            bound_ifaces = [dev_iface_map[d] for d in ac_devs if isinstance(d, str) and d in dev_iface_map]
            is_ts = "tailscale" in conn_id.lower() or any(i.startswith("tailscale") for i in bound_ifaces)
            is_vpn = bool(ap.get("Vpn", False)) or conn_type in {"vpn", "wireguard", "tun"} or is_ts
            if is_ts:
                tailscale_present = True
            if is_vpn:
                vpn_present = True

            active_conns.append(
                ActiveConnectionInfo(
                    connection_id=conn_id,
                    connection_type=conn_type,
                    state=ac_state,
                    interfaces=bound_ifaces,
                    is_vpn=is_vpn,
                    is_tailscale=is_ts,
                )
            )

        summary = NetworkManagerSummary(
            availability="available",
            state=nm_state,
            connectivity=nm_conn,
            wireless_enabled=wireless_enabled,
            tailscale_present=tailscale_present,
            vpn_present=vpn_present,
            active_connections=active_conns,
        )
        return (
            summary,
            FeatureCapability(
                feature="network_manager",
                availability="available",
                source="org.freedesktop.NetworkManager",
            ),
        )

    async def _collect_dns(self, ifindex_map: dict[int, str]) -> tuple[DnsSummary, FeatureCapability]:
        res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.resolve1",
            object_path="/org/freedesktop/resolve1",
            interface="org.freedesktop.DBus.Properties",
            member="GetAll",
            signature="s",
            body=["org.freedesktop.resolve1.Manager"],
        )
        if not res.ok or not isinstance(res.value, dict):
            avail: FeatureAvailability = res.availability if not res.ok else "unknown"
            return (
                DnsSummary(availability=avail, service_available=False, reason=res.error_message),
                FeatureCapability(
                    feature="dns",
                    availability=avail,
                    reason=res.error_message,
                    source="org.freedesktop.resolve1",
                ),
            )

        props = res.value
        servers: list[DnsServerInfo] = []
        raw_dns = props.get("DNS")
        if isinstance(raw_dns, list):
            for entry in raw_dns:
                if not isinstance(entry, (list, tuple)) or len(entry) < 3:
                    continue
                ifindex_val, family_val, raw_bytes = entry[0], entry[1], entry[2]
                if not isinstance(family_val, int):
                    continue
                addr_bytes = bytes(raw_bytes) if isinstance(raw_bytes, (bytes, bytearray, list)) else b""
                try:
                    if family_val == socket.AF_INET and len(addr_bytes) == 4:
                        ip_str = socket.inet_ntop(socket.AF_INET, addr_bytes)
                        fam_label = "ipv4"
                    elif family_val == socket.AF_INET6 and len(addr_bytes) == 16:
                        ip_str = socket.inet_ntop(socket.AF_INET6, addr_bytes)
                        fam_label = "ipv6"
                    else:
                        continue
                except OSError:
                    continue
                idx = ifindex_val if isinstance(ifindex_val, int) and ifindex_val > 0 else None
                servers.append(
                    DnsServerInfo(
                        address=ip_str,
                        family="ipv4" if fam_label == "ipv4" else "ipv6",
                        interface=ifindex_map.get(idx) if idx is not None else None,
                        ifindex=idx,
                    )
                )

        search_domains: list[str] = []
        routing_count = 0
        raw_domains = props.get("Domains")
        if isinstance(raw_domains, list):
            for entry in raw_domains:
                if not isinstance(entry, (list, tuple)) or len(entry) < 3:
                    continue
                domain = str(entry[1])
                routing_only = bool(entry[2])
                if routing_only:
                    routing_count += 1
                elif domain and domain not in search_domains:
                    search_domains.append(domain)

        summary = DnsSummary(
            availability="available",
            service_available=True,
            stub_listener=str(props["DNSStubListener"]) if props.get("DNSStubListener") else None,
            dnssec=str(props["DNSSEC"]) if props.get("DNSSEC") else None,
            dns_over_tls=str(props["DNSOverTLS"]) if props.get("DNSOverTLS") else None,
            resolv_conf_mode=str(props["ResolvConfMode"]) if props.get("ResolvConfMode") else None,
            servers=servers,
            search_domains=search_domains,
            routing_domains_count=routing_count,
        )
        return (
            summary,
            FeatureCapability(
                feature="dns",
                availability="available",
                source="org.freedesktop.resolve1",
            ),
        )

    async def _collect_firewall(self) -> tuple[FirewallSummary, FeatureCapability]:
        active_res = await self._dbus.call(
            bus="system",
            service="org.fedoraproject.FirewallD1",
            object_path="/org/fedoraproject/FirewallD1",
            interface="org.fedoraproject.FirewallD1.zone",
            member="getActiveZones",
        )
        if not active_res.ok or not isinstance(active_res.value, dict):
            avail: FeatureAvailability = active_res.availability if not active_res.ok else "unknown"
            return (
                FirewallSummary(availability=avail, running=False, reason=active_res.error_message),
                FeatureCapability(
                    feature="firewall",
                    availability=avail,
                    reason=active_res.error_message,
                    source="org.fedoraproject.FirewallD1",
                    missing_permissions=(
                        ["org.fedoraproject.FirewallD1.info"] if avail == "permission_limited" else []
                    ),
                ),
            )

        def_res = await self._dbus.call(
            bus="system",
            service="org.fedoraproject.FirewallD1",
            object_path="/org/fedoraproject/FirewallD1",
            interface="org.fedoraproject.FirewallD1",
            member="getDefaultZone",
        )
        default_zone = str(def_res.value) if def_res.ok and def_res.value else None

        zones: list[FirewallZoneInfo] = []
        for zone_name in sorted(active_res.value.keys()):
            zone_meta = active_res.value[zone_name]
            meta_dict = zone_meta if isinstance(zone_meta, dict) else {}
            ifaces = (
                [str(i) for i in meta_dict.get("interfaces", [])]
                if isinstance(meta_dict.get("interfaces"), list)
                else []
            )
            sources = (
                [str(s) for s in meta_dict.get("sources", [])]
                if isinstance(meta_dict.get("sources"), list)
                else []
            )

            settings_res = await self._dbus.call(
                bus="system",
                service="org.fedoraproject.FirewallD1",
                object_path="/org/fedoraproject/FirewallD1",
                interface="org.fedoraproject.FirewallD1.zone",
                member="getZoneSettings2",
                signature="s",
                body=[str(zone_name)],
            )
            settings = (
                settings_res.value if (settings_res.ok and isinstance(settings_res.value, dict)) else {}
            )

            raw_ports_val = settings.get("ports")
            raw_ports: list[Any] = raw_ports_val if isinstance(raw_ports_val, list) else []
            formatted_ports: list[str] = []
            for p_entry in raw_ports:
                if isinstance(p_entry, (list, tuple)) and len(p_entry) >= 2:
                    formatted_ports.append(f"{p_entry[0]}/{p_entry[1]}")

            raw_svcs_val = settings.get("services")
            raw_services: list[Any] = raw_svcs_val if isinstance(raw_svcs_val, list) else []
            raw_rules_val = settings.get("rules_str")
            raw_rules: list[Any] = raw_rules_val if isinstance(raw_rules_val, list) else []

            zones.append(
                FirewallZoneInfo(
                    name=str(zone_name),
                    target=str(settings["target"]) if settings.get("target") else None,
                    interfaces=ifaces,
                    sources=sources,
                    services=[str(s) for s in raw_services],
                    ports=formatted_ports,
                    rich_rules=[str(r) for r in raw_rules],
                    masquerade=(
                        bool(settings["masquerade"]) if isinstance(settings.get("masquerade"), bool) else None
                    ),
                    forward=(
                        bool(settings["forward"]) if isinstance(settings.get("forward"), bool) else None
                    ),
                )
            )

        summary = FirewallSummary(
            availability="available",
            running=True,
            default_zone=default_zone,
            active_zones=zones,
        )
        return (
            summary,
            FeatureCapability(
                feature="firewall",
                availability="available",
                source="org.fedoraproject.FirewallD1",
            ),
        )
