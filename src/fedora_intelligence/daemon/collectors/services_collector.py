"""Read-only M1-C2 ServicesCollector: system & current-user systemd unit/process/cgroup state.

Security & resource guarantees:
- Strictly read-only D-Bus access through `ReadOnlyDbusClient` (Properties.Get/GetAll,
  Manager.ListUnits, Manager.ListUnitsByNames). NEVER invokes StartUnit, StopUnit,
  RestartUnit, ReloadUnit, EnableUnitFiles, MaskUnitFiles, or SetUnitProperties.
- Preserves strict separation between the system manager and the current user's session
  manager; NEVER inspects other users' private user managers.
- Bounded detail queries (`max_detailed_services`) to stay lightweight on 16 GB ThinkPad
  hardware without issuing hundreds of per-unit D-Bus calls.
- Reports `attribution_availability = "permission_limited"` whenever another UID's process
  details are inaccessible, and normalizes systemd UINT64_MAX sentinel counters to `None`.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fedora_intelligence.common.models import CollectorCapability, utc_now
from fedora_intelligence.common.models_m1c import (
    FeatureAvailability,
    FeatureCapability,
    summarize_feature_capabilities,
)
from fedora_intelligence.common.models_m1c2 import (
    ManagerUnitsSummary,
    ServiceProcessInfo,
    ServicesSnapshot,
    UnitDetailInfo,
    UnitScope,
)
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.collectors.dbus_client import DbusBusKind, ReadOnlyDbusClient

# systemd uses UINT64_MAX (2**64 - 1) to signify "not set / accounting disabled".
_SYSTEMD_UNSET_U64_THRESHOLD = 1 << 63

# High-value platform & Fedora Intelligence services prioritized for bounded detail inspection.
DEFAULT_PRIORITY_SERVICES: frozenset[str] = frozenset(
    {
        "hermes-gateway.service",
        "fi-daemon.service",
        "NetworkManager.service",
        "firewalld.service",
        "systemd-resolved.service",
        "auditd.service",
        "upower.service",
        "udisks2.service",
        "tuned.service",
        "tuned-ppd.service",
        "tailscaled.service",
        "systemd-journald.service",
        "sshd.service",
        "pipewire.service",
        "wireplumber.service",
    }
)


def _normalize_u64(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if val < 0 or val >= _SYSTEMD_UNSET_U64_THRESHOLD:
        return None
    return val


def _unit_type_from_name(unit_name: str) -> str:
    if "." in unit_name:
        return unit_name.rsplit(".", 1)[1]
    return "unknown"


def _read_proc_status_uid(proc_root: Path, pid: int) -> int | None:
    try:
        text = (proc_root / str(pid) / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    return None


def _read_proc_comm(proc_root: Path, pid: int) -> tuple[str | None, OSError | None]:
    try:
        val = (proc_root / str(pid) / "comm").read_text(encoding="utf-8", errors="replace").strip()
        return (val if val else None), None
    except OSError as exc:
        return None, exc


def _read_cgroup_memory_current(cgroup_root: Path, cgroup_path: str | None) -> int | None:
    """Optional unprivileged cgroup v2 memory.current fallback when D-Bus returns unset."""
    if not cgroup_path:
        return None
    rel = cgroup_path.lstrip("/")
    if not rel or ".." in rel:
        return None
    mem_file = cgroup_root / rel / "memory.current"
    try:
        raw = mem_file.read_text(encoding="utf-8", errors="replace").strip()
        val = int(raw)
        return val if val >= 0 else None
    except (OSError, ValueError):
        return None


class ServicesCollector(BaseCollector[ServicesSnapshot]):
    """Read-only system and current-user systemd service & cgroup collector."""

    name = "services"

    def __init__(
        self,
        *,
        dbus_client: ReadOnlyDbusClient | None = None,
        proc_root: Path = Path("/proc"),
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        max_detailed_services: int = 20,
        priority_services: frozenset[str] = DEFAULT_PRIORITY_SERVICES,
        current_uid: int | None = None,
    ) -> None:
        if max_detailed_services < 1 or max_detailed_services > 100:
            raise ValueError("max_detailed_services must be within [1, 100]")
        self._dbus = dbus_client or ReadOnlyDbusClient()
        self._proc_root = proc_root
        self._cgroup_root = cgroup_root
        self._max_detailed_services = max_detailed_services
        self._priority_services = priority_services
        self._current_uid = current_uid

    async def collect(self) -> tuple[ServicesSnapshot | None, CollectorCapability]:
        now = utc_now()
        features: dict[str, FeatureCapability] = {}

        sys_summary, sys_feat = await self._collect_manager(bus="system", scope="system")
        features["system_manager"] = sys_feat

        usr_summary, usr_feat = await self._collect_manager(bus="session", scope="user")
        features["user_manager"] = usr_feat

        any_proc_limited = any(
            u.process is not None and u.process.attribution_availability == "permission_limited"
            for u in (*sys_summary.detailed_services, *usr_summary.detailed_services)
        )
        features["process_attribution"] = FeatureCapability(
            feature="process_attribution",
            availability="permission_limited" if any_proc_limited else "available",
            reason=(
                "Other-UID service process details are restricted under unprivileged execution"
                if any_proc_limited
                else None
            ),
            source=str(self._proc_root),
        )

        avail_f, unavail_f, missing_p = summarize_feature_capabilities(features)
        if sys_feat.availability != "available" and usr_feat.availability != "available":
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="Neither system nor current-user systemd D-Bus manager is reachable",
                available_features=avail_f,
                unavailable_features=unavail_f,
                missing_permissions=missing_p,
                last_checked_at=now,
            )

        snapshot = ServicesSnapshot(
            collected_at=now,
            system_manager=sys_summary,
            user_manager=usr_summary,
            features=features,
        )

        degraded = sys_feat.availability != "available" or usr_feat.availability != "available"
        return snapshot, CollectorCapability(
            collector=self.name,
            status="degraded" if degraded else "available",
            reason=(
                f"Partial systemd visibility (system:{sys_feat.availability}, user:{usr_feat.availability})"
                if degraded
                else None
            ),
            available_features=avail_f,
            unavailable_features=unavail_f,
            missing_permissions=missing_p,
            last_checked_at=now,
        )

    async def _collect_manager(
        self, *, bus: DbusBusKind, scope: UnitScope
    ) -> tuple[ManagerUnitsSummary, FeatureCapability]:
        feat_name = f"{scope}_manager"
        list_res = await self._dbus.call(
            bus=bus,
            service="org.freedesktop.systemd1",
            object_path="/org/freedesktop/systemd1",
            interface="org.freedesktop.systemd1.Manager",
            member="ListUnits",
        )
        if not list_res.ok or not isinstance(list_res.value, list):
            avail: FeatureAvailability = list_res.availability if not list_res.ok else "unknown"
            return (
                ManagerUnitsSummary(scope=scope, availability=avail, reason=list_res.error_message),
                FeatureCapability(
                    feature=feat_name,
                    availability=avail,
                    reason=list_res.error_message,
                    source=f"org.freedesktop.systemd1 ({bus})",
                ),
            )

        state_res = await self._dbus.call(
            bus=bus,
            service="org.freedesktop.systemd1",
            object_path="/org/freedesktop/systemd1",
            interface="org.freedesktop.DBus.Properties",
            member="Get",
            signature="ss",
            body=["org.freedesktop.systemd1.Manager", "SystemState"],
        )
        manager_state = str(state_res.value) if state_res.ok and state_res.value else None

        loaded_count = 0
        active_count = 0
        running_count = 0
        failed_count = 0
        inactive_count = 0
        service_count = 0

        failed_entries: list[tuple[str, str, str, str, str, str]] = []
        priority_entries: list[tuple[str, str, str, str, str, str]] = []
        running_service_entries: list[tuple[str, str, str, str, str, str]] = []

        for raw in list_res.value:
            if not isinstance(raw, (list, tuple)) or len(raw) < 7:
                continue
            unit_name = str(raw[0])
            desc = str(raw[1])
            load_state = str(raw[2])
            active_state = str(raw[3])
            sub_state = str(raw[4])
            obj_path = str(raw[6])
            unit_type = _unit_type_from_name(unit_name)

            if load_state == "loaded":
                loaded_count += 1
            if active_state == "active":
                active_count += 1
            if sub_state == "running":
                running_count += 1
            if active_state == "failed":
                failed_count += 1
                failed_entries.append((unit_name, desc, load_state, active_state, sub_state, obj_path))
            if active_state == "inactive":
                inactive_count += 1
            if unit_type == "service":
                service_count += 1
                if unit_name in self._priority_services:
                    priority_entries.append((unit_name, desc, load_state, active_state, sub_state, obj_path))
                elif sub_state == "running":
                    running_service_entries.append(
                        (unit_name, desc, load_state, active_state, sub_state, obj_path)
                    )

        # Build failed units list (capped safely to prevent runaway payloads)
        failed_units: list[UnitDetailInfo] = []
        for u_name, desc, load_s, act_s, sub_s, obj_path in failed_entries[: self._max_detailed_services]:
            detail = await self._inspect_unit_detail(
                bus=bus,
                scope=scope,
                unit_name=u_name,
                description=desc,
                load_state=load_s,
                active_state=act_s,
                sub_state=sub_s,
                object_path=obj_path,
            )
            failed_units.append(detail)

        # Select bounded detailed services: failed services + priority services + running services
        selected: list[tuple[str, str, str, str, str, str]] = []
        seen_names: set[str] = set()
        for bucket in (
            [e for e in failed_entries if _unit_type_from_name(e[0]) == "service"],
            priority_entries,
            running_service_entries,
        ):
            for entry in bucket:
                if entry[0] in seen_names:
                    continue
                if len(selected) >= self._max_detailed_services:
                    break
                seen_names.add(entry[0])
                selected.append(entry)

        detailed_services: list[UnitDetailInfo] = []
        for u_name, desc, load_s, act_s, sub_s, obj_path in selected:
            detail = await self._inspect_unit_detail(
                bus=bus,
                scope=scope,
                unit_name=u_name,
                description=desc,
                load_state=load_s,
                active_state=act_s,
                sub_state=sub_s,
                object_path=obj_path,
            )
            detailed_services.append(detail)

        summary = ManagerUnitsSummary(
            scope=scope,
            availability="available",
            manager_state=manager_state,
            loaded_count=loaded_count,
            active_count=active_count,
            running_count=running_count,
            failed_count=failed_count,
            inactive_count=inactive_count,
            service_count=service_count,
            failed_units=failed_units,
            detailed_services=detailed_services,
        )
        return (
            summary,
            FeatureCapability(
                feature=feat_name,
                availability="available",
                source=f"org.freedesktop.systemd1 ({bus})",
            ),
        )

    async def _inspect_unit_detail(
        self,
        *,
        bus: DbusBusKind,
        scope: UnitScope,
        unit_name: str,
        description: str,
        load_state: str,
        active_state: str,
        sub_state: str,
        object_path: str,
    ) -> UnitDetailInfo:
        unit_type = _unit_type_from_name(unit_name)
        fragment_path: str | None = None
        process_info: ServiceProcessInfo | None = None

        if object_path.startswith("/org/freedesktop/systemd1/unit/"):
            unit_props_res = await self._dbus.call(
                bus=bus,
                service="org.freedesktop.systemd1",
                object_path=object_path,
                interface="org.freedesktop.DBus.Properties",
                member="GetAll",
                signature="s",
                body=["org.freedesktop.systemd1.Unit"],
            )
            if unit_props_res.ok and isinstance(unit_props_res.value, dict):
                fp = unit_props_res.value.get("FragmentPath")
                if isinstance(fp, str) and fp:
                    fragment_path = fp

            if unit_type == "service":
                svc_props_res = await self._dbus.call(
                    bus=bus,
                    service="org.freedesktop.systemd1",
                    object_path=object_path,
                    interface="org.freedesktop.DBus.Properties",
                    member="GetAll",
                    signature="s",
                    body=["org.freedesktop.systemd1.Service"],
                )
                if svc_props_res.ok and isinstance(svc_props_res.value, dict):
                    process_info = self._build_process_info(svc_props_res.value)

        return UnitDetailInfo(
            name=unit_name,
            unit_type=unit_type,
            scope=scope,
            load_state=load_state,
            active_state=active_state,
            sub_state=sub_state,
            description=description,
            fragment_path=fragment_path,
            process=process_info,
        )

    def _build_process_info(self, svc_props: dict[str, Any]) -> ServiceProcessInfo:
        uid_self = os.geteuid() if self._current_uid is None else self._current_uid
        raw_pid = svc_props.get("MainPID")
        pid = raw_pid if isinstance(raw_pid, int) and raw_pid > 0 else None

        cg_raw = svc_props.get("ControlGroup")
        cgroup_path = str(cg_raw) if isinstance(cg_raw, str) and cg_raw else None

        mem_bytes = _normalize_u64(svc_props.get("MemoryCurrent"))
        if mem_bytes is None:
            mem_bytes = _read_cgroup_memory_current(self._cgroup_root, cgroup_path)
        cpu_nsec = _normalize_u64(svc_props.get("CPUUsageNSec"))

        if pid is None:
            return ServiceProcessInfo(
                pid=None,
                process_name=None,
                owner_uid=None,
                attribution_availability="not_detected",
                cgroup_path=cgroup_path,
                memory_current_bytes=mem_bytes,
                cpu_usage_nsec=cpu_nsec,
            )

        owner_uid = _read_proc_status_uid(self._proc_root, pid)
        comm, comm_err = _read_proc_comm(self._proc_root, pid)

        attr_avail: FeatureAvailability
        if isinstance(comm_err, PermissionError):
            attr_avail = "permission_limited"
        elif owner_uid is not None and owner_uid != uid_self:
            # Other-UID process: comm/status may be readable on standard hidepid=0, but
            # deeper inspection (/proc/<pid>/fd, /environ) is restricted by UID boundary.
            attr_avail = "permission_limited"
        elif comm is not None:
            attr_avail = "available"
        else:
            attr_avail = "not_detected"

        return ServiceProcessInfo(
            pid=pid,
            process_name=comm,
            owner_uid=owner_uid,
            attribution_availability=attr_avail,
            cgroup_path=cgroup_path,
            memory_current_bytes=mem_bytes,
            cpu_usage_nsec=cpu_nsec,
        )
