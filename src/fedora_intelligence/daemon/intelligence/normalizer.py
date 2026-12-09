"""Deterministic observation normalizer across all six M1-C1 and M1-C2 domains.

Design guarantees:
- Preserves capability (`availability`, `availability_reason`) strictly independent from
  freshness (`ObservationFreshness`).
- Never fabricates missing telemetry or converts permission-limited fields into zeros.
- Produces deterministic fingerprints and correlation keys for deduplication and
  cross-collector correlation (e.g., failed service + socket listener).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any

from fedora_intelligence.common.models import utc_now
from fedora_intelligence.common.models_m1c import (
    FeatureAvailability,
    FeatureCapability,
    HardwareSnapshot,
    ObservationFreshness,
    PowerSnapshot,
    StorageSnapshot,
)
from fedora_intelligence.common.models_m1c2 import (
    NetworkSnapshot,
    SecuritySnapshot,
    ServicesSnapshot,
)
from fedora_intelligence.common.models_m1c3 import (
    ConfidenceLevel,
    DomainName,
    NormalizedObservation,
)


def make_fingerprint(*parts: str) -> str:
    """Stable deterministic 16-hex-char SHA-256 fingerprint."""
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def make_observation_id(fingerprint: str, collected_at: datetime) -> str:
    """Unique deterministic observation ID scoped to fingerprint + collection timestamp."""
    raw = f"{fingerprint}|{collected_at.isoformat()}".encode()
    return f"obs_{hashlib.sha256(raw).hexdigest()[:16]}"


def _confidence_for(availability: FeatureAvailability, freshness: ObservationFreshness) -> ConfidenceLevel:
    if availability != "available":
        return "low"
    if freshness.stale:
        return "medium"
    return "high"


def _default_freshness(collected_at: datetime, interval_seconds: float = 60.0) -> ObservationFreshness:
    return ObservationFreshness(
        collected_at=collected_at,
        last_success_at=collected_at,
        age_seconds=0.0,
        stale=False,
        stale_after_seconds=interval_seconds * 2.5,
        interval_seconds=interval_seconds,
    )


def _feat_avail(
    features: dict[str, FeatureCapability],
    key: str,
    fallback: FeatureAvailability = "unknown",
) -> tuple[FeatureAvailability, str | None, str]:
    feat = features.get(key)
    if feat is None:
        return fallback, None, key
    return feat.availability, feat.reason, feat.source or key


def _build_obs(
    *,
    domain: DomainName,
    feature: str,
    observation_type: str,
    value: Any | None,
    unit: str | None,
    collected_at: datetime,
    source_timestamp: datetime | None,
    source_collector: str,
    availability: FeatureAvailability,
    availability_reason: str | None,
    freshness: ObservationFreshness,
    provenance: str,
    correlation_key: str | None = None,
) -> NormalizedObservation:
    fp = make_fingerprint(domain, feature, observation_type)
    obs_id = make_observation_id(fp, collected_at)
    return NormalizedObservation(
        observation_id=obs_id,
        domain=domain,
        feature=feature,
        observation_type=observation_type,
        value=value,
        unit=unit,
        collected_at=collected_at,
        source_timestamp=source_timestamp,
        source_collector=source_collector,
        availability=availability,
        availability_reason=availability_reason,
        freshness=freshness,
        confidence=_confidence_for(availability, freshness),
        provenance=provenance,
        fingerprint=fp,
        correlation_key=correlation_key,
    )


def compute_observations_digest(observations: list[NormalizedObservation]) -> str:
    """Compute a material digest ignoring volatile timestamps to skip redundant DB writes."""
    canonical = [
        {
            "domain": obs.domain,
            "feature": obs.feature,
            "type": obs.observation_type,
            "availability": obs.availability,
            "stale": obs.freshness.stale,
            "value": obs.value,
        }
        for obs in sorted(observations, key=lambda o: (o.domain, o.feature, o.observation_type))
    ]
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


# ---------------------------------------------------------------------------
# Per-Domain Normalizers
# ---------------------------------------------------------------------------


def normalize_hardware(
    snapshot: HardwareSnapshot | None,
    freshness: ObservationFreshness | None = None,
) -> list[NormalizedObservation]:
    now = snapshot.collected_at if snapshot is not None else utc_now()
    fresh = freshness or _default_freshness(now, interval_seconds=15.0)
    if snapshot is None:
        return [
            _build_obs(
                domain="hardware",
                feature="hardware_collector",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=None,
                source_collector="hardware",
                availability="temporarily_unavailable",
                availability_reason="Hardware snapshot unavailable",
                freshness=fresh,
                provenance="HardwareCollector",
            )
        ]

    obs: list[NormalizedObservation] = []

    hw_avail, hw_reason, hw_src = _feat_avail(snapshot.features, "hwmon_sensors")
    obs.append(
        _build_obs(
            domain="hardware",
            feature="cpu_package_temp",
            observation_type="metric",
            value=snapshot.cpu_package_temp_c,
            unit="celsius",
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="hardware",
            availability="available" if snapshot.cpu_package_temp_c is not None else hw_avail,
            availability_reason=None if snapshot.cpu_package_temp_c is not None else hw_reason,
            freshness=fresh,
            provenance=hw_src,
        )
    )

    if snapshot.sensors:
        max_sensor = max(snapshot.sensors, key=lambda s: s.temp_c)
        obs.append(
            _build_obs(
                domain="hardware",
                feature="thermal_sensors_max",
                observation_type="metric",
                value={
                    "sensor_id": max_sensor.sensor_id,
                    "driver": max_sensor.driver,
                    "label": max_sensor.label,
                    "temp_c": max_sensor.temp_c,
                    "max_c": max_sensor.max_c,
                    "crit_c": max_sensor.crit_c,
                    "sensor_count": len(snapshot.sensors),
                    "filtered_count": snapshot.filtered_sensor_count,
                },
                unit="celsius",
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="hardware",
                availability="available",
                availability_reason=None,
                freshness=fresh,
                provenance=hw_src,
            )
        )

    fan_avail, fan_reason, fan_src = _feat_avail(snapshot.features, "fan_telemetry")
    obs.append(
        _build_obs(
            domain="hardware",
            feature="fan_telemetry",
            observation_type="state",
            value=[f.model_dump(mode="json") for f in snapshot.fans] if snapshot.fans else None,
            unit="rpm",
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="hardware",
            availability=fan_avail,
            availability_reason=fan_reason,
            freshness=fresh,
            provenance=fan_src,
        )
    )

    dgpu_avail, dgpu_reason, dgpu_src = _feat_avail(snapshot.features, "discrete_gpu", "not_detected")
    obs.append(
        _build_obs(
            domain="hardware",
            feature="discrete_gpu",
            observation_type="capability",
            value={
                "detected": snapshot.gpu.discrete_gpu_detected,
                "drm_cards": snapshot.gpu.drm_cards,
                "drivers": snapshot.gpu.drivers,
            },
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="hardware",
            availability=dgpu_avail,
            availability_reason=dgpu_reason,
            freshness=fresh,
            provenance=dgpu_src,
        )
    )

    if snapshot.cpu is not None:
        obs.append(
            _build_obs(
                domain="hardware",
                feature="cpu_scaling",
                observation_type="state",
                value=snapshot.cpu.model_dump(mode="json"),
                unit="mhz",
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="hardware",
                availability=_feat_avail(snapshot.features, "cpu_topology", "available")[0],
                availability_reason=None,
                freshness=fresh,
                provenance="/proc/cpuinfo + /sys/devices/system/cpu",
            )
        )

    return obs


def normalize_power(
    snapshot: PowerSnapshot | None,
    freshness: ObservationFreshness | None = None,
) -> list[NormalizedObservation]:
    now = snapshot.collected_at if snapshot is not None else utc_now()
    fresh = freshness or _default_freshness(now, interval_seconds=30.0)
    if snapshot is None:
        return [
            _build_obs(
                domain="power",
                feature="power_collector",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=None,
                source_collector="power",
                availability="temporarily_unavailable",
                availability_reason="Power snapshot unavailable",
                freshness=fresh,
                provenance="PowerCollector",
            )
        ]

    obs: list[NormalizedObservation] = []
    ac_avail, ac_reason, ac_src = _feat_avail(snapshot.features, "ac_power")
    obs.append(
        _build_obs(
            domain="power",
            feature="ac_power",
            observation_type="state",
            value=snapshot.on_ac_power,
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="power",
            availability=ac_avail,
            availability_reason=ac_reason,
            freshness=fresh,
            provenance=ac_src,
        )
    )

    bat_avail, bat_reason, bat_src = _feat_avail(snapshot.features, "battery", "not_detected")
    bat = snapshot.battery
    obs.append(
        _build_obs(
            domain="power",
            feature="battery_charge",
            observation_type="metric",
            value=(
                {
                    "percentage": bat.percentage,
                    "on_ac_power": snapshot.on_ac_power,
                    "charge_state": bat.charge_state,
                    "raw_status": bat.raw_status,
                    "threshold_controlled_pause": bat.threshold_controlled_pause,
                    "charge_start_threshold": bat.charge_start_threshold,
                    "charge_end_threshold": bat.charge_end_threshold,
                }
                if bat is not None
                else None
            ),
            unit="percent",
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="power",
            availability=bat_avail,
            availability_reason=bat_reason,
            freshness=fresh,
            provenance=bat_src,
        )
    )

    obs.append(
        _build_obs(
            domain="power",
            feature="battery_health",
            observation_type="metric",
            value=(
                {
                    "health_percent": bat.health_percent,
                    "cycle_count": bat.cycle_count,
                    "energy_full_wh": bat.energy_full_wh,
                    "energy_full_design_wh": bat.energy_full_design_wh,
                }
                if bat is not None
                else None
            ),
            unit="percent",
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="power",
            availability="available" if (bat is not None and bat.health_percent is not None) else bat_avail,
            availability_reason=bat_reason,
            freshness=fresh,
            provenance=bat_src,
        )
    )

    prof_avail, prof_reason, prof_src = _feat_avail(snapshot.features, "power_profile")
    obs.append(
        _build_obs(
            domain="power",
            feature="power_profile",
            observation_type="state",
            value=snapshot.power_profile.model_dump(mode="json") if snapshot.power_profile else None,
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="power",
            availability=prof_avail,
            availability_reason=prof_reason,
            freshness=fresh,
            provenance=prof_src,
        )
    )
    return obs


def normalize_storage(
    snapshot: StorageSnapshot | None,
    freshness: ObservationFreshness | None = None,
) -> list[NormalizedObservation]:
    now = snapshot.collected_at if snapshot is not None else utc_now()
    fresh = freshness or _default_freshness(now, interval_seconds=300.0)
    if snapshot is None:
        return [
            _build_obs(
                domain="storage",
                feature="storage_collector",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=None,
                source_collector="storage",
                availability="temporarily_unavailable",
                availability_reason="Storage snapshot unavailable",
                freshness=fresh,
                provenance="StorageCollector",
            )
        ]

    obs: list[NormalizedObservation] = []
    mount_avail, mount_reason, mount_src = _feat_avail(snapshot.features, "mounts")
    if snapshot.mounts:
        for mount in snapshot.mounts:
            obs.append(
                _build_obs(
                    domain="storage",
                    feature=f"mount_usage:{mount.mountpoint}",
                    observation_type="metric",
                    value=mount.model_dump(mode="json"),
                    unit="percent",
                    collected_at=now,
                    source_timestamp=snapshot.collected_at,
                    source_collector="storage",
                    availability="available",
                    availability_reason=None,
                    freshness=fresh,
                    provenance=mount_src,
                    correlation_key=f"mount:{mount.mountpoint}",
                )
            )
    else:
        obs.append(
            _build_obs(
                domain="storage",
                feature="mounts",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="storage",
                availability=mount_avail,
                availability_reason=mount_reason,
                freshness=fresh,
                provenance=mount_src,
            )
        )

    nvme_avail, nvme_reason, nvme_src = _feat_avail(snapshot.features, "nvme_smart")
    if snapshot.nvme_drives:
        for drive in snapshot.nvme_drives:
            label = drive.model or drive.drive_path.rsplit("/", 1)[-1]
            obs.append(
                _build_obs(
                    domain="storage",
                    feature=f"nvme_smart:{label}",
                    observation_type="state",
                    value={
                        "drive_path": drive.drive_path,
                        "model": drive.model,
                        "smart": drive.smart.model_dump(mode="json"),
                        "health": drive.health.model_dump(mode="json"),
                    },
                    unit=None,
                    collected_at=now,
                    source_timestamp=snapshot.collected_at,
                    source_collector="storage",
                    availability=nvme_avail,
                    availability_reason=nvme_reason,
                    freshness=fresh,
                    provenance=nvme_src,
                    correlation_key=f"nvme:{drive.drive_path}",
                )
            )
    else:
        obs.append(
            _build_obs(
                domain="storage",
                feature="nvme_smart",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="storage",
                availability=nvme_avail,
                availability_reason=nvme_reason,
                freshness=fresh,
                provenance=nvme_src,
            )
        )

    snap_avail, snap_reason, snap_src = _feat_avail(snapshot.features, "snapper_snapshots")
    obs.append(
        _build_obs(
            domain="storage",
            feature="snapper_snapshots",
            observation_type="capability",
            value=snapshot.snapper.model_dump(mode="json") if snapshot.snapper else None,
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="storage",
            availability=snap_avail,
            availability_reason=snap_reason,
            freshness=fresh,
            provenance=snap_src,
        )
    )

    if "btrfs_chunk_detail" in snapshot.features:
        b_avail, b_reason, b_src = _feat_avail(snapshot.features, "btrfs_chunk_detail")
        obs.append(
            _build_obs(
                domain="storage",
                feature="btrfs_chunk_detail",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="storage",
                availability=b_avail,
                availability_reason=b_reason,
                freshness=fresh,
                provenance=b_src,
            )
        )

    return obs


def normalize_network(
    snapshot: NetworkSnapshot | None,
    freshness: ObservationFreshness | None = None,
) -> list[NormalizedObservation]:
    now = snapshot.collected_at if snapshot is not None else utc_now()
    fresh = freshness or _default_freshness(now, interval_seconds=60.0)
    if snapshot is None:
        return [
            _build_obs(
                domain="network",
                feature="network_collector",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=None,
                source_collector="network",
                availability="temporarily_unavailable",
                availability_reason="Network snapshot unavailable",
                freshness=fresh,
                provenance="NetworkCollector",
            )
        ]

    obs: list[NormalizedObservation] = []
    nm = snapshot.network_manager
    obs.append(
        _build_obs(
            domain="network",
            feature="network_connectivity",
            observation_type="state",
            value={
                "state": nm.state,
                "connectivity": nm.connectivity,
                "wireless_enabled": nm.wireless_enabled,
                "tailscale_present": nm.tailscale_present,
                "vpn_present": nm.vpn_present,
                "active_connection_count": len(nm.active_connections),
            },
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="network",
            availability=nm.availability,
            availability_reason=nm.reason,
            freshness=fresh,
            provenance="org.freedesktop.NetworkManager",
        )
    )

    dns = snapshot.dns
    obs.append(
        _build_obs(
            domain="network",
            feature="dns_status",
            observation_type="state",
            value={
                "service_available": dns.service_available,
                "server_count": len(dns.servers),
                "search_domains": dns.search_domains,
                "stub_listener": dns.stub_listener,
                "dnssec": dns.dnssec,
            },
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="network",
            availability=dns.availability,
            availability_reason=dns.reason,
            freshness=fresh,
            provenance="org.freedesktop.resolve1",
        )
    )

    fw = snapshot.firewall
    obs.append(
        _build_obs(
            domain="network",
            feature="firewall_status",
            observation_type="state",
            value={
                "running": fw.running,
                "default_zone": fw.default_zone,
                "active_zones": [z.name for z in fw.active_zones],
            },
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="network",
            availability=fw.availability,
            availability_reason=fw.reason,
            freshness=fresh,
            provenance="org.fedoraproject.FirewallD1",
        )
    )

    for sock in snapshot.listening_sockets:
        if sock.is_loopback_bind:
            continue
        corr = f"service:{sock.unit_name}" if sock.unit_name else f"listener:{sock.protocol}:{sock.port}"
        obs.append(
            _build_obs(
                domain="network",
                feature=f"listener:{sock.protocol}:{sock.bind_address}:{sock.port}",
                observation_type="security_context",
                value=sock.model_dump(mode="json"),
                unit=None,
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="network",
                availability="available",
                availability_reason=None,
                freshness=fresh,
                provenance="/proc/net + FirewallD",
                correlation_key=corr,
            )
        )

    return obs


def normalize_security(
    snapshot: SecuritySnapshot | None,
    freshness: ObservationFreshness | None = None,
) -> list[NormalizedObservation]:
    now = snapshot.collected_at if snapshot is not None else utc_now()
    fresh = freshness or _default_freshness(now, interval_seconds=60.0)
    if snapshot is None:
        return [
            _build_obs(
                domain="security",
                feature="security_collector",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=None,
                source_collector="security",
                availability="temporarily_unavailable",
                availability_reason="Security snapshot unavailable",
                freshness=fresh,
                provenance="SecurityCollector",
            )
        ]

    obs: list[NormalizedObservation] = []
    se = snapshot.selinux
    obs.append(
        _build_obs(
            domain="security",
            feature="selinux_status",
            observation_type="state",
            value=se.model_dump(mode="json"),
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="security",
            availability=se.availability,
            availability_reason=se.reason,
            freshness=fresh,
            provenance="/sys/fs/selinux + /etc/selinux/config",
        )
    )

    audit = snapshot.audit
    obs.append(
        _build_obs(
            domain="security",
            feature="audit_avc_visibility",
            observation_type="capability",
            value={
                "journal_scope": audit.journal_scope,
                "audit_service_availability": audit.audit_service_availability,
                "audit_service_active_state": audit.audit_service_active_state,
                "audit_record_visibility": audit.audit_record_visibility,
                "avc_record_count": audit.avc_record_count,
                "last_visible_record_at": (
                    audit.last_visible_record_at.isoformat() if audit.last_visible_record_at else None
                ),
            },
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="security",
            availability=audit.audit_record_visibility,
            availability_reason=audit.reason,
            freshness=fresh,
            provenance="auditd / FI_JOURNAL_SCOPE",
        )
    )

    kp = snapshot.kernel_posture
    obs.append(
        _build_obs(
            domain="security",
            feature="kernel_security_posture",
            observation_type="state",
            value=kp.model_dump(mode="json"),
            unit=None,
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="security",
            availability=kp.lockdown_availability,
            availability_reason=None,
            freshness=fresh,
            provenance="/sys/kernel/security/lockdown + /proc/sys/kernel",
        )
    )

    ls = snapshot.listener_summary
    obs.append(
        _build_obs(
            domain="security",
            feature="listener_exposure_summary",
            observation_type="security_context",
            value={
                "total_listeners": ls.total_listeners,
                "known_expected_count": ls.known_expected_count,
                "loopback_only_count": ls.loopback_only_count,
                "unidentified_wildcard_count": ls.unidentified_wildcard_count,
                "permission_limited_attribution_count": ls.permission_limited_attribution_count,
            },
            unit="count",
            collected_at=now,
            source_timestamp=snapshot.collected_at,
            source_collector="security",
            availability=_feat_avail(snapshot.features, "listener_context")[0],
            availability_reason=None,
            freshness=fresh,
            provenance="/proc/net + FirewallD",
        )
    )
    return obs


def normalize_services(
    snapshot: ServicesSnapshot | None,
    freshness: ObservationFreshness | None = None,
) -> list[NormalizedObservation]:
    now = snapshot.collected_at if snapshot is not None else utc_now()
    fresh = freshness or _default_freshness(now, interval_seconds=30.0)
    if snapshot is None:
        return [
            _build_obs(
                domain="services",
                feature="services_collector",
                observation_type="capability",
                value=None,
                unit=None,
                collected_at=now,
                source_timestamp=None,
                source_collector="services",
                availability="temporarily_unavailable",
                availability_reason="Services snapshot unavailable",
                freshness=fresh,
                provenance="ServicesCollector",
            )
        ]

    obs: list[NormalizedObservation] = []
    for mgr in (snapshot.system_manager, snapshot.user_manager):
        obs.append(
            _build_obs(
                domain="services",
                feature=f"systemd_manager:{mgr.scope}",
                observation_type="state",
                value={
                    "scope": mgr.scope,
                    "manager_state": mgr.manager_state,
                    "loaded_count": mgr.loaded_count,
                    "active_count": mgr.active_count,
                    "running_count": mgr.running_count,
                    "failed_count": mgr.failed_count,
                    "inactive_count": mgr.inactive_count,
                    "service_count": mgr.service_count,
                },
                unit="count",
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="services",
                availability=mgr.availability,
                availability_reason=mgr.reason,
                freshness=fresh,
                provenance=f"org.freedesktop.systemd1 ({mgr.scope})",
            )
        )
        for failed in mgr.failed_units:
            obs.append(
                _build_obs(
                    domain="services",
                    feature=f"systemd_failed_unit:{mgr.scope}:{failed.name}",
                    observation_type="state",
                    value=failed.model_dump(mode="json"),
                    unit=None,
                    collected_at=now,
                    source_timestamp=snapshot.collected_at,
                    source_collector="services",
                    availability="available",
                    availability_reason=None,
                    freshness=fresh,
                    provenance=f"org.freedesktop.systemd1 ({mgr.scope})",
                    correlation_key=f"service:{failed.name}",
                )
            )

    if "process_attribution" in snapshot.features:
        pa_avail, pa_reason, pa_src = _feat_avail(snapshot.features, "process_attribution")
        obs.append(
            _build_obs(
                domain="services",
                feature="process_attribution",
                observation_type="capability",
                value={"availability": pa_avail},
                unit=None,
                collected_at=now,
                source_timestamp=snapshot.collected_at,
                source_collector="services",
                availability=pa_avail,
                availability_reason=pa_reason,
                freshness=fresh,
                provenance=pa_src,
            )
        )
    return obs
