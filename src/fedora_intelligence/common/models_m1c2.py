"""M1-C2 domain models: Network, Security, and Services read-only intelligence schemas.

Strictly additive module preserving all existing M1-B (`common/models.py`) and M1-C1
(`common/models_m1c.py`) models and serialized JSON contracts unchanged.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import Field

from fedora_intelligence.common.config import JournalScope
from fedora_intelligence.common.models import StrictModel, utc_now
from fedora_intelligence.common.models_m1c import FeatureAvailability, FeatureCapability

# ---------------------------------------------------------------------------
# Network Intelligence Models (M1-C2)
# ---------------------------------------------------------------------------

SocketProtocol = Literal["tcp", "tcp6", "udp", "udp6"]

ListenerClassification = Literal[
    "known_expected_application",
    "loopback_only",
    "unidentified_listener",
    "permission_limited_listener",
]


class NetworkInterfaceInfo(StrictModel):
    """Read-only network interface identity, link state, addresses, and counters."""

    name: str = Field(min_length=1, max_length=64)
    interface_type: str = Field(min_length=1, max_length=32)
    oper_state: str = Field(default="unknown", max_length=32)
    admin_state: str | None = Field(default=None, max_length=32)
    mac_address: str | None = None
    mtu: int | None = Field(default=None, ge=0)
    speed_mbps: int | None = Field(default=None, ge=0)
    carrier: bool | None = None
    flags: list[str] = Field(default_factory=list)
    ipv4_addresses: list[str] = Field(default_factory=list)
    ipv6_addresses: list[str] = Field(default_factory=list)
    rx_bytes: int | None = Field(default=None, ge=0)
    tx_bytes: int | None = Field(default=None, ge=0)
    rx_packets: int | None = Field(default=None, ge=0)
    tx_packets: int | None = Field(default=None, ge=0)
    rx_errors: int | None = Field(default=None, ge=0)
    tx_errors: int | None = Field(default=None, ge=0)
    rx_dropped: int | None = Field(default=None, ge=0)
    tx_dropped: int | None = Field(default=None, ge=0)


class ActiveConnectionInfo(StrictModel):
    """Non-secret active NetworkManager connection summary."""

    connection_id: str
    connection_type: str
    state: str
    interfaces: list[str] = Field(default_factory=list)
    is_vpn: bool = False
    is_tailscale: bool = False


class NetworkManagerSummary(StrictModel):
    """Read-only NetworkManager state and active connection inventory."""

    availability: FeatureAvailability
    state: str | None = None
    connectivity: str | None = None
    wireless_enabled: bool | None = None
    tailscale_present: bool = False
    vpn_present: bool = False
    active_connections: list[ActiveConnectionInfo] = Field(default_factory=list)
    reason: str | None = None


class DnsServerInfo(StrictModel):
    """Configured DNS resolver entry from systemd-resolved."""

    address: str
    family: Literal["ipv4", "ipv6"]
    interface: str | None = None
    ifindex: int | None = None


class DnsSummary(StrictModel):
    """Read-only systemd-resolved status and DNS configuration (no active DNS probes)."""

    availability: FeatureAvailability
    service_available: bool = False
    stub_listener: str | None = None
    dnssec: str | None = None
    dns_over_tls: str | None = None
    resolv_conf_mode: str | None = None
    servers: list[DnsServerInfo] = Field(default_factory=list)
    search_domains: list[str] = Field(default_factory=list)
    routing_domains_count: int = Field(default=0, ge=0)
    reason: str | None = None


class FirewallZoneInfo(StrictModel):
    """Read-only FirewallD active zone configuration."""

    name: str
    target: str | None = None
    interfaces: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    ports: list[str] = Field(default_factory=list)
    rich_rules: list[str] = Field(default_factory=list)
    masquerade: bool | None = None
    forward: bool | None = None


class FirewallSummary(StrictModel):
    """Read-only FirewallD operational state and active zone policies."""

    availability: FeatureAvailability
    running: bool = False
    default_zone: str | None = None
    active_zones: list[FirewallZoneInfo] = Field(default_factory=list)
    reason: str | None = None


class ListeningSocketInfo(StrictModel):
    """Read-only listening socket with strictly separated exposure dimensions.

    Separates four independent facts without collapsing them into one boolean:
    1. `listener_active` — a socket is actively listening on `bind_address:port`.
    2. `firewall_permits_port` / `firewall_permitted_zones` — local FirewallD policy.
    3. `potential_interfaces` — local interfaces that could carry traffic to this bind.
    4. `external_reachability_verified` — always False in M1-C2 (no external scans).
    """

    protocol: SocketProtocol
    bind_address: str
    port: int = Field(ge=0, le=65535)
    is_wildcard_bind: bool
    is_loopback_bind: bool
    owner_uid: int | None = Field(default=None, ge=0)
    pid: int | None = Field(default=None, ge=1)
    process_name: str | None = None
    unit_name: str | None = None
    attribution_availability: FeatureAvailability = "unknown"

    listener_active: bool = True
    firewall_permits_port: bool | None = None
    firewall_permitted_zones: list[str] = Field(default_factory=list)
    potential_interfaces: list[str] = Field(default_factory=list)
    external_reachability_verified: Literal[False] = False

    classification: ListenerClassification
    severity: Literal["info"] = "info"
    application_label: str | None = None
    notes: list[str] = Field(default_factory=list)


class NetworkSnapshot(StrictModel):
    """Read-only M1-C2 network, DNS, FirewallD, and listener snapshot."""

    collected_at: datetime = Field(default_factory=utc_now)
    interfaces: list[NetworkInterfaceInfo] = Field(default_factory=list)
    network_manager: NetworkManagerSummary
    dns: DnsSummary
    firewall: FirewallSummary
    listening_sockets: list[ListeningSocketInfo] = Field(default_factory=list)
    features: dict[str, FeatureCapability] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Security Posture Intelligence Models (M1-C2)
# ---------------------------------------------------------------------------

SelinuxMode = Literal["enforcing", "permissive", "disabled", "unknown"]


class SelinuxStatusInfo(StrictModel):
    """Read-only SELinux enforcement and policy state."""

    availability: FeatureAvailability
    enabled: bool | None = None
    mode: SelinuxMode = "unknown"
    configured_mode: str | None = None
    policy_type: str | None = None
    policy_version: int | None = Field(default=None, ge=0)
    selinuxfs_mounted: bool = False
    reason: str | None = None


class AuditVisibilityInfo(StrictModel):
    """Explicit separation of audit service presence vs. unprivileged AVC visibility.

    `avc_record_count` MUST remain `None` when audit records are inaccessible — never
    fabricated as `0`.
    """

    journal_scope: JournalScope = "user_only"
    audit_service_availability: FeatureAvailability
    audit_service_active_state: str | None = None
    audit_record_visibility: FeatureAvailability
    avc_record_count: int | None = Field(default=None, ge=0)
    last_visible_record_at: datetime | None = None
    reason: str | None = None


class KernelSecurityPostureInfo(StrictModel):
    """Read-only unprivileged kernel security sysfs/procfs attributes."""

    lockdown_availability: FeatureAvailability
    lockdown_mode: str | None = None
    kptr_restrict: int | None = None
    yama_ptrace_scope: int | None = None
    unprivileged_bpf_disabled: int | None = None
    security_mounts: list[str] = Field(default_factory=list)


class SecurityListenerSummary(StrictModel):
    """Read-only security context summary of active listening sockets."""

    total_listeners: int = Field(default=0, ge=0)
    known_expected_count: int = Field(default=0, ge=0)
    loopback_only_count: int = Field(default=0, ge=0)
    unidentified_wildcard_count: int = Field(default=0, ge=0)
    permission_limited_attribution_count: int = Field(default=0, ge=0)
    listeners: list[ListeningSocketInfo] = Field(default_factory=list)


class SecuritySnapshot(StrictModel):
    """Read-only M1-C2 security posture snapshot (observation only, no incident engine)."""

    collected_at: datetime = Field(default_factory=utc_now)
    selinux: SelinuxStatusInfo
    audit: AuditVisibilityInfo
    kernel_posture: KernelSecurityPostureInfo
    listener_summary: SecurityListenerSummary
    features: dict[str, FeatureCapability] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Services Intelligence Models (M1-C2)
# ---------------------------------------------------------------------------

UnitScope = Literal["system", "user"]


class ServiceProcessInfo(StrictModel):
    """Bounded, unprivileged process & cgroup resource attribution for a service unit."""

    pid: int | None = Field(default=None, ge=1)
    process_name: str | None = None
    owner_uid: int | None = Field(default=None, ge=0)
    attribution_availability: FeatureAvailability = "unknown"
    cgroup_path: str | None = None
    memory_current_bytes: int | None = Field(default=None, ge=0)
    cpu_usage_nsec: int | None = Field(default=None, ge=0)


class UnitDetailInfo(StrictModel):
    """Read-only systemd unit state and optional bounded process/cgroup metadata."""

    name: str
    unit_type: str
    scope: UnitScope
    load_state: str
    active_state: str
    sub_state: str
    description: str = ""
    fragment_path: str | None = None
    process: ServiceProcessInfo | None = None


class ManagerUnitsSummary(StrictModel):
    """Read-only summary of one systemd manager (system or current user)."""

    scope: UnitScope
    availability: FeatureAvailability
    manager_state: str | None = None
    loaded_count: int = Field(default=0, ge=0)
    active_count: int = Field(default=0, ge=0)
    running_count: int = Field(default=0, ge=0)
    failed_count: int = Field(default=0, ge=0)
    inactive_count: int = Field(default=0, ge=0)
    service_count: int = Field(default=0, ge=0)
    failed_units: list[UnitDetailInfo] = Field(default_factory=list)
    detailed_services: list[UnitDetailInfo] = Field(default_factory=list)
    reason: str | None = None


class ServicesSnapshot(StrictModel):
    """Read-only M1-C2 system and current-user systemd service snapshot."""

    collected_at: datetime = Field(default_factory=utc_now)
    system_manager: ManagerUnitsSummary
    user_manager: ManagerUnitsSummary
    features: dict[str, FeatureCapability] = Field(default_factory=dict)
