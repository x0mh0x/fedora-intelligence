"""Read-only M1-C2 SecurityCollector: SELinux, audit/AVC visibility, kernel posture, listeners.

Strict security boundaries:
- Preserves `FI_JOURNAL_SCOPE=user_only` (never widens journal scope or opens system journals).
- NEVER accesses root-only audit logs or invokes `ausearch` / `sudo` / `pkexec`.
- NEVER fabricates `0` AVC records when audit visibility is restricted — `avc_record_count`
  MUST remain `None` with `audit_record_visibility = "permission_limited"`.
- Observation layer only: no incident engine, no remediation, no SELinux/kernel mutations.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fedora_intelligence.common.config import JournalScope
from fedora_intelligence.common.models import CollectorCapability, utc_now
from fedora_intelligence.common.models_m1c import (
    FeatureAvailability,
    FeatureCapability,
    summarize_feature_capabilities,
)
from fedora_intelligence.common.models_m1c2 import (
    AuditVisibilityInfo,
    FirewallSummary,
    FirewallZoneInfo,
    KernelSecurityPostureInfo,
    SecurityListenerSummary,
    SecuritySnapshot,
    SelinuxMode,
    SelinuxStatusInfo,
)
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.collectors.dbus_client import ReadOnlyDbusClient
from fedora_intelligence.daemon.collectors.socket_inventory import collect_listening_sockets

_BRACKETED_MODE_RE = re.compile(r"\[([^\]]+)\]")
_VALID_JOURNAL_SCOPES: frozenset[str] = frozenset({"user_only", "auto"})


def _read_text(path: Path) -> tuple[str | None, OSError | None]:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip(), None
    except OSError as exc:
        return None, exc


def _parse_int(raw: str | None) -> int | None:
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _parse_selinux_config(text: str | None) -> tuple[str | None, str | None]:
    """Extract SELINUX= and SELINUXTYPE= from /etc/selinux/config."""
    if not text:
        return None, None
    configured_mode: str | None = None
    policy_type: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key_u = key.strip().upper()
        val_s = val.strip().lower()
        if key_u == "SELINUX" and val_s:
            configured_mode = val_s
        elif key_u == "SELINUXTYPE" and val_s:
            policy_type = val_s
    return configured_mode, policy_type


class SecurityCollector(BaseCollector[SecuritySnapshot]):
    """Read-only SELinux, audit/AVC capability, kernel posture, and listener exposure collector."""

    name = "security"

    def __init__(
        self,
        *,
        dbus_client: ReadOnlyDbusClient | None = None,
        journal_scope: JournalScope = "user_only",
        selinux_fs_root: Path = Path("/sys/fs/selinux"),
        selinux_config_path: Path = Path("/etc/selinux/config"),
        lockdown_path: Path = Path("/sys/kernel/security/lockdown"),
        proc_sys_kernel_root: Path = Path("/proc/sys/kernel"),
        mounts_path: Path = Path("/proc/mounts"),
        proc_net_root: Path = Path("/proc/net"),
        proc_root: Path = Path("/proc"),
        current_uid: int | None = None,
    ) -> None:
        if journal_scope not in _VALID_JOURNAL_SCOPES:
            raise ValueError(f"Unsupported journal_scope {journal_scope!r}; expected 'user_only' or 'auto'")
        self._dbus = dbus_client or ReadOnlyDbusClient()
        self._journal_scope: JournalScope = journal_scope
        self._selinux_fs_root = selinux_fs_root
        self._selinux_config_path = selinux_config_path
        self._lockdown_path = lockdown_path
        self._proc_sys_kernel_root = proc_sys_kernel_root
        self._mounts_path = mounts_path
        self._proc_net_root = proc_net_root
        self._proc_root = proc_root
        self._current_uid = current_uid

    @property
    def journal_scope(self) -> JournalScope:
        return self._journal_scope

    async def collect(self) -> tuple[SecuritySnapshot | None, CollectorCapability]:
        now = utc_now()
        features: dict[str, FeatureCapability] = {}

        security_mounts = self._collect_security_mounts()
        selinux_info, selinux_feat = self._collect_selinux(security_mounts)
        features["selinux"] = selinux_feat

        audit_info, audit_svc_feat, audit_vis_feat = await self._collect_audit_visibility()
        features["audit_service"] = audit_svc_feat
        features["audit_avc_visibility"] = audit_vis_feat

        kernel_posture, kernel_feat = self._collect_kernel_posture(security_mounts)
        features["kernel_security"] = kernel_feat

        firewall = await self._fetch_firewall_summary()
        listeners, sock_avail, sock_reason = collect_listening_sockets(
            proc_net_root=self._proc_net_root,
            proc_root=self._proc_root,
            firewall=firewall,
            current_uid=self._current_uid,
        )
        features["listener_context"] = FeatureCapability(
            feature="listener_context",
            availability=sock_avail,
            reason=sock_reason,
            source=str(self._proc_net_root),
        )

        listener_summary = SecurityListenerSummary(
            total_listeners=len(listeners),
            known_expected_count=sum(
                1 for s in listeners if s.classification == "known_expected_application"
            ),
            loopback_only_count=sum(1 for s in listeners if s.classification == "loopback_only"),
            unidentified_wildcard_count=sum(
                1 for s in listeners if s.is_wildcard_bind and s.classification == "unidentified_listener"
            ),
            permission_limited_attribution_count=sum(
                1 for s in listeners if s.attribution_availability == "permission_limited"
            ),
            listeners=listeners,
        )

        any_core = any(
            f.availability == "available" for f in (selinux_feat, kernel_feat, features["listener_context"])
        )
        avail_f, unavail_f, missing_p = summarize_feature_capabilities(features)
        if not any_core:
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="No SELinux, kernel security posture, or socket sources were readable",
                available_features=avail_f,
                unavailable_features=unavail_f,
                missing_permissions=missing_p,
                last_checked_at=now,
            )

        snapshot = SecuritySnapshot(
            collected_at=now,
            selinux=selinux_info,
            audit=audit_info,
            kernel_posture=kernel_posture,
            listener_summary=listener_summary,
            features=features,
        )

        # Expected unprivileged audit/AVC permission limitation does NOT mark the collector failed.
        core_degraded = selinux_feat.availability not in ("available", "not_detected")
        return snapshot, CollectorCapability(
            collector=self.name,
            status="degraded" if core_degraded else "available",
            reason=(
                f"SELinux telemetry {selinux_feat.availability}: {selinux_feat.reason}"
                if core_degraded
                else None
            ),
            available_features=avail_f,
            unavailable_features=unavail_f,
            missing_permissions=missing_p,
            last_checked_at=now,
        )

    def _collect_security_mounts(self) -> list[str]:
        text, _ = _read_text(self._mounts_path)
        if not text:
            return []
        found: list[str] = []
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            fstype = parts[2]
            if fstype in {"selinuxfs", "securityfs", "efivarfs"} and fstype not in found:
                found.append(fstype)
        return sorted(found)

    def _collect_selinux(self, security_mounts: list[str]) -> tuple[SelinuxStatusInfo, FeatureCapability]:
        cfg_text, _ = _read_text(self._selinux_config_path)
        configured_mode, policy_type = _parse_selinux_config(cfg_text)

        selinuxfs_mounted = "selinuxfs" in security_mounts or self._selinux_fs_root.is_dir()
        enforce_text, enforce_err = _read_text(self._selinux_fs_root / "enforce")
        policyvers_text, _ = _read_text(self._selinux_fs_root / "policyvers")
        policy_version = _parse_int(policyvers_text)

        if enforce_text in {"0", "1"}:
            mode: SelinuxMode = "enforcing" if enforce_text == "1" else "permissive"
            info = SelinuxStatusInfo(
                availability="available",
                enabled=True,
                mode=mode,
                configured_mode=configured_mode,
                policy_type=policy_type,
                policy_version=policy_version,
                selinuxfs_mounted=True,
            )
            return info, FeatureCapability(
                feature="selinux",
                availability="available",
                source=str(self._selinux_fs_root),
            )

        if isinstance(enforce_err, PermissionError):
            info = SelinuxStatusInfo(
                availability="permission_limited",
                enabled=None,
                mode="unknown",
                configured_mode=configured_mode,
                policy_type=policy_type,
                policy_version=policy_version,
                selinuxfs_mounted=selinuxfs_mounted,
                reason="Permission denied reading selinuxfs enforce attribute",
            )
            return info, FeatureCapability(
                feature="selinux",
                availability="permission_limited",
                reason=info.reason,
                source=str(self._selinux_fs_root),
            )

        # selinuxfs absent: if /etc/selinux/config exists with disabled, report disabled; else not_detected.
        if configured_mode == "disabled":
            info = SelinuxStatusInfo(
                availability="available",
                enabled=False,
                mode="disabled",
                configured_mode=configured_mode,
                policy_type=policy_type,
                policy_version=None,
                selinuxfs_mounted=False,
                reason="SELinux is disabled in configuration and selinuxfs is not mounted",
            )
            return info, FeatureCapability(
                feature="selinux",
                availability="available",
                reason=info.reason,
                source=str(self._selinux_config_path),
            )

        info = SelinuxStatusInfo(
            availability="not_detected",
            enabled=False if cfg_text is not None else None,
            mode="disabled" if cfg_text is not None else "unknown",
            configured_mode=configured_mode,
            policy_type=policy_type,
            policy_version=None,
            selinuxfs_mounted=False,
            reason="selinuxfs is not mounted on this host",
        )
        return info, FeatureCapability(
            feature="selinux",
            availability="not_detected",
            reason=info.reason,
            source=str(self._selinux_fs_root),
        )

    async def _collect_audit_visibility(
        self,
    ) -> tuple[AuditVisibilityInfo, FeatureCapability, FeatureCapability]:
        """Report audit service state independently from restricted AVC record visibility."""
        svc_avail: FeatureAvailability = "temporarily_unavailable"
        svc_active: str | None = None

        unit_res = await self._dbus.call(
            bus="system",
            service="org.freedesktop.systemd1",
            object_path="/org/freedesktop/systemd1",
            interface="org.freedesktop.systemd1.Manager",
            member="ListUnitsByNames",
            signature="as",
            body=[["auditd.service"]],
        )
        if unit_res.ok and isinstance(unit_res.value, list) and unit_res.value:
            entry = unit_res.value[0]
            if isinstance(entry, (list, tuple)) and len(entry) >= 5:
                load_state = str(entry[2])
                active_state = str(entry[3])
                svc_active = active_state
                svc_avail = "not_detected" if load_state == "not-found" else "available"
        elif not unit_res.ok:
            svc_avail = unit_res.availability

        # Strict M1-B/M1-C2 security boundary:
        # Audit logs are root-only and journal_scope=user_only is preserved; never open
        # /var/log/audit/audit.log, never run ausearch, and NEVER fabricate 0 AVC records.
        if self._journal_scope == "user_only":
            reason = (
                "Audit logs require root/CAP_AUDIT_READ and system journal access is disabled by "
                "policy (FI_JOURNAL_SCOPE=user_only); AVC count is unavailable (null, not zero)."
            )
        else:
            reason = (
                "Audit logs require root/CAP_AUDIT_READ under unprivileged execution; "
                "AVC count is unavailable (null, not zero)."
            )

        audit_info = AuditVisibilityInfo(
            journal_scope=self._journal_scope,
            audit_service_availability=svc_avail,
            audit_service_active_state=svc_active,
            audit_record_visibility="permission_limited",
            avc_record_count=None,
            last_visible_record_at=None,
            reason=reason,
        )

        svc_feat = FeatureCapability(
            feature="audit_service",
            availability=svc_avail,
            reason=None if svc_avail == "available" else unit_res.error_message,
            source="org.freedesktop.systemd1 (auditd.service)",
        )
        vis_feat = FeatureCapability(
            feature="audit_avc_visibility",
            availability="permission_limited",
            reason=reason,
            source="auditd / sd-journal",
            missing_permissions=["CAP_AUDIT_READ"],
        )
        return audit_info, svc_feat, vis_feat

    def _collect_kernel_posture(
        self, security_mounts: list[str]
    ) -> tuple[KernelSecurityPostureInfo, FeatureCapability]:
        lockdown_text, lockdown_err = _read_text(self._lockdown_path)
        lockdown_mode: str | None = None
        lockdown_avail: FeatureAvailability
        if lockdown_text:
            match = _BRACKETED_MODE_RE.search(lockdown_text)
            lockdown_mode = match.group(1).strip() if match else lockdown_text
            lockdown_avail = "available"
        elif isinstance(lockdown_err, PermissionError):
            lockdown_avail = "permission_limited"
        else:
            lockdown_avail = "not_detected"

        kptr = _parse_int(_read_text(self._proc_sys_kernel_root / "kptr_restrict")[0])
        yama = _parse_int(_read_text(self._proc_sys_kernel_root / "yama" / "ptrace_scope")[0])
        bpf = _parse_int(_read_text(self._proc_sys_kernel_root / "unprivileged_bpf_disabled")[0])

        any_readable = (
            lockdown_avail == "available"
            or any(v is not None for v in (kptr, yama, bpf))
            or bool(security_mounts)
        )
        posture = KernelSecurityPostureInfo(
            lockdown_availability=lockdown_avail,
            lockdown_mode=lockdown_mode,
            kptr_restrict=kptr,
            yama_ptrace_scope=yama,
            unprivileged_bpf_disabled=bpf,
            security_mounts=security_mounts,
        )
        return posture, FeatureCapability(
            feature="kernel_security",
            availability="available" if any_readable else "not_detected",
            reason=None if any_readable else "Kernel security posture sysfs/procfs attributes unreadable",
            source=str(self._lockdown_path),
        )

    async def _fetch_firewall_summary(self) -> FirewallSummary:
        """Read-only FirewallD lookup for accurate listener exposure context."""
        active_res = await self._dbus.call(
            bus="system",
            service="org.fedoraproject.FirewallD1",
            object_path="/org/fedoraproject/FirewallD1",
            interface="org.fedoraproject.FirewallD1.zone",
            member="getActiveZones",
        )
        if not active_res.ok or not isinstance(active_res.value, dict):
            return FirewallSummary(
                availability=active_res.availability if not active_res.ok else "unknown",
                running=False,
                reason=active_res.error_message,
            )

        zones: list[FirewallZoneInfo] = []
        for zone_name in sorted(active_res.value.keys()):
            zmeta: Any = active_res.value[zone_name]
            meta_dict = zmeta if isinstance(zmeta, dict) else {}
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
            ports = [f"{p[0]}/{p[1]}" for p in raw_ports if isinstance(p, (list, tuple)) and len(p) >= 2]
            raw_svcs_val = settings.get("services")
            raw_svcs: list[Any] = raw_svcs_val if isinstance(raw_svcs_val, list) else []
            zones.append(
                FirewallZoneInfo(
                    name=str(zone_name),
                    target=str(settings["target"]) if settings.get("target") else None,
                    interfaces=ifaces,
                    sources=sources,
                    services=[str(s) for s in raw_svcs],
                    ports=ports,
                )
            )
        return FirewallSummary(availability="available", running=True, active_zones=zones)
