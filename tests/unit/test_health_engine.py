"""Unit tests for M1-C3 ObservationNormalizer and deterministic HealthEngine."""

from __future__ import annotations

from datetime import UTC, datetime

from fedora_intelligence.common.models_m1c import (
    BatterySnapshot,
    FanReading,
    FeatureCapability,
    GpuInfo,
    HardwareSnapshot,
    MountUsageInfo,
    NvmeDriveInfo,
    NvmeHealthAssessment,
    NvmeSmartAttributes,
    ObservationFreshness,
    PowerProfileSnapshot,
    PowerSnapshot,
    SnapperStatusInfo,
    StorageSnapshot,
)
from fedora_intelligence.common.models_m1c2 import (
    AuditVisibilityInfo,
    DnsSummary,
    FirewallSummary,
    FirewallZoneInfo,
    KernelSecurityPostureInfo,
    ListeningSocketInfo,
    ManagerUnitsSummary,
    NetworkManagerSummary,
    NetworkSnapshot,
    SecurityListenerSummary,
    SecuritySnapshot,
    SelinuxStatusInfo,
    ServicesSnapshot,
    UnitDetailInfo,
)
from fedora_intelligence.daemon.intelligence import (
    HealthEngine,
    normalize_hardware,
    normalize_network,
    normalize_power,
    normalize_security,
    normalize_services,
    normalize_storage,
)

FIXED_NOW = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)


def _fresh(*, stale: bool = False) -> ObservationFreshness:
    return ObservationFreshness(
        collected_at=FIXED_NOW,
        last_success_at=FIXED_NOW,
        age_seconds=120.0 if stale else 0.0,
        stale=stale,
        stale_after_seconds=60.0,
        interval_seconds=30.0,
    )


def _healthy_thinkpad_observations(*, stale_hw: bool = False) -> list:
    hw = HardwareSnapshot(
        collected_at=FIXED_NOW,
        cpu_package_temp_c=49.0,
        fans=[FanReading(fan_id="hwmon7:fan1", driver="thinkpad", rpm=0, status="enabled", level="auto")],
        gpu=GpuInfo(drm_cards=["card1"], drivers=["i915"], discrete_gpu_detected=False),
        features={
            "hwmon_sensors": FeatureCapability(feature="hwmon_sensors", availability="available"),
            "fan_telemetry": FeatureCapability(feature="fan_telemetry", availability="available"),
            "discrete_gpu": FeatureCapability(feature="discrete_gpu", availability="not_detected"),
        },
    )
    pwr = PowerSnapshot(
        collected_at=FIXED_NOW,
        on_ac_power=True,
        battery=BatterySnapshot(
            percentage=78.0,
            raw_status="Not charging",
            upower_state="pending-charge",
            charge_state="threshold_controlled",
            threshold_controlled_pause=True,
            health_percent=85.0,
            cycle_count=120,
            charge_start_threshold=75,
            charge_end_threshold=80,
        ),
        power_profile=PowerProfileSnapshot(active_profile="balanced", available_profiles=["balanced"]),
        features={
            "ac_power": FeatureCapability(feature="ac_power", availability="available"),
            "battery": FeatureCapability(feature="battery", availability="available"),
            "power_profile": FeatureCapability(feature="power_profile", availability="available"),
        },
    )
    st = StorageSnapshot(
        collected_at=FIXED_NOW,
        mounts=[
            MountUsageInfo(
                mountpoint="/",
                device="/dev/mapper/root",
                fstype="btrfs",
                total_bytes=100_000,
                used_bytes=20_000,
                available_bytes=80_000,
                used_percent=20.0,
            )
        ],
        nvme_drives=[
            NvmeDriveInfo(
                drive_path="/org/freedesktop/UDisks2/drives/nvme0",
                model="Samsung SSD 990 PRO 1TB",
                smart=NvmeSmartAttributes(
                    temperature_c=39.0,
                    warning_temp_c=81.85,
                    available_spare_percent=100,
                    spare_threshold_percent=10,
                    percent_used=0,
                    media_errors=0,
                ),
                health=NvmeHealthAssessment(classification="healthy"),
            )
        ],
        snapper=SnapperStatusInfo(
            configs_availability="available",
            snapshots_availability="permission_limited",
            snapshot_counts={"root": None},
        ),
        features={
            "mounts": FeatureCapability(feature="mounts", availability="available"),
            "nvme_smart": FeatureCapability(feature="nvme_smart", availability="available"),
            "snapper_snapshots": FeatureCapability(
                feature="snapper_snapshots", availability="permission_limited"
            ),
            "btrfs_chunk_detail": FeatureCapability(
                feature="btrfs_chunk_detail", availability="permission_limited"
            ),
        },
    )
    hermes_sock = ListeningSocketInfo(
        protocol="tcp",
        bind_address="0.0.0.0",
        port=9120,
        is_wildcard_bind=True,
        is_loopback_bind=False,
        owner_uid=1000,
        pid=26689,
        process_name="hermes",
        unit_name="hermes-gateway.service",
        attribution_availability="available",
        listener_active=True,
        firewall_permits_port=True,
        firewall_permitted_zones=["FedoraWorkstation", "trusted"],
        potential_interfaces=["tailscale0", "wlp4s0"],
        external_reachability_verified=False,
        classification="known_expected_application",
        severity="info",
        application_label="Hermes Webapp (hermes-gateway.service)",
    )
    net = NetworkSnapshot(
        collected_at=FIXED_NOW,
        network_manager=NetworkManagerSummary(
            availability="available", state="connected_global", connectivity="full", tailscale_present=True
        ),
        dns=DnsSummary(availability="available", service_available=True),
        firewall=FirewallSummary(
            availability="available",
            running=True,
            default_zone="FedoraWorkstation",
            active_zones=[
                FirewallZoneInfo(name="FedoraWorkstation", target="default", interfaces=["wlp4s0"])
            ],
        ),
        listening_sockets=[hermes_sock],
    )
    sec = SecuritySnapshot(
        collected_at=FIXED_NOW,
        selinux=SelinuxStatusInfo(
            availability="available",
            enabled=True,
            mode="enforcing",
            configured_mode="enforcing",
            policy_type="targeted",
            policy_version=35,
            selinuxfs_mounted=True,
        ),
        audit=AuditVisibilityInfo(
            journal_scope="user_only",
            audit_service_availability="available",
            audit_service_active_state="active",
            audit_record_visibility="permission_limited",
            avc_record_count=None,
        ),
        kernel_posture=KernelSecurityPostureInfo(
            lockdown_availability="available", lockdown_mode="integrity"
        ),
        listener_summary=SecurityListenerSummary(
            total_listeners=1, known_expected_count=1, listeners=[hermes_sock]
        ),
        features={
            "listener_context": FeatureCapability(feature="listener_context", availability="available")
        },
    )
    svcs = ServicesSnapshot(
        collected_at=FIXED_NOW,
        system_manager=ManagerUnitsSummary(
            scope="system",
            availability="available",
            manager_state="running",
            loaded_count=500,
            failed_count=0,
        ),
        user_manager=ManagerUnitsSummary(
            scope="user", availability="available", manager_state="running", loaded_count=200, failed_count=0
        ),
        features={
            "process_attribution": FeatureCapability(
                feature="process_attribution", availability="permission_limited"
            )
        },
    )
    return [
        *normalize_hardware(hw, _fresh(stale=stale_hw)),
        *normalize_power(pwr, _fresh()),
        *normalize_storage(st, _fresh()),
        *normalize_network(net, _fresh()),
        *normalize_security(sec, _fresh()),
        *normalize_services(svcs, _fresh()),
    ]


def test_health_engine_healthy_baseline_and_determinism() -> None:
    engine = HealthEngine()
    assert engine.enable_psi_thresholds is False

    obs = _healthy_thinkpad_observations()
    a1 = engine.evaluate(obs, evaluated_at=FIXED_NOW)
    a2 = engine.evaluate(obs, evaluated_at=FIXED_NOW)
    assert a1.model_dump() == a2.model_dump()

    assert a1.overall_severity == "healthy"
    assert a1.psi_thresholds_enabled is False
    for dom in ("hardware", "power", "storage", "network", "security", "services"):
        assert a1.domains[dom].severity == "healthy"

    # Non-incident informational items MUST NOT produce incident candidates
    all_findings = [f for d in a1.domains.values() for f in d.findings]
    assert all(not f.is_incident_candidate for f in all_findings)
    # Hermes 9120 and battery threshold pause are informational only
    rule_ids = {f.rule_id for f in all_findings}
    assert "network.listener.known_expected" in rule_ids
    assert "power.battery.threshold_controlled" in rule_ids
    # Permission-limited Snapper, AVC, and process attribution are explicit data quality notes
    assert any("snapper_snapshots" in n for n in a1.domains["storage"].data_quality_notes)
    assert any("avc_record_count=null" in n for n in a1.domains["security"].data_quality_notes)


def test_missing_and_stale_observations_never_silently_healthy() -> None:
    engine = HealthEngine()
    empty = engine.evaluate([], evaluated_at=FIXED_NOW)
    assert empty.overall_severity == "unknown"
    assert empty.confidence == "low"
    for dom_a in empty.domains.values():
        assert dom_a.severity == "unknown"

    stale_obs = _healthy_thinkpad_observations(stale_hw=True)
    assessed = engine.evaluate(stale_obs, evaluated_at=FIXED_NOW)
    assert assessed.domains["hardware"].stale is True
    assert assessed.domains["hardware"].confidence == "medium"
    assert any("stale" in n.lower() for n in assessed.domains["hardware"].data_quality_notes)


def test_hardware_power_storage_security_services_rules() -> None:
    engine = HealthEngine()

    # 1. Hardware critical CPU temp
    hw_hot = HardwareSnapshot(
        collected_at=FIXED_NOW,
        cpu_package_temp_c=96.5,
        features={"hwmon_sensors": FeatureCapability(feature="hwmon_sensors", availability="available")},
    )
    # 2. Power: moderate wear (60.21%) is attention (non-incident), low battery on battery power is critical
    pwr_low = PowerSnapshot(
        collected_at=FIXED_NOW,
        on_ac_power=False,
        battery=BatterySnapshot(
            percentage=9.0, charge_state="discharging", health_percent=60.21, cycle_count=449
        ),
        features={
            "ac_power": FeatureCapability(feature="ac_power", availability="available"),
            "battery": FeatureCapability(feature="battery", availability="available"),
        },
    )
    # 3. Storage: historical NVMe media_errors alone -> attention (NOT critical!), mount 96% -> critical
    st_mix = StorageSnapshot(
        collected_at=FIXED_NOW,
        mounts=[
            MountUsageInfo(
                mountpoint="/",
                device="/dev/nvme0n1p3",
                fstype="btrfs",
                total_bytes=100,
                used_bytes=96,
                available_bytes=4,
                used_percent=96.0,
            )
        ],
        nvme_drives=[
            NvmeDriveInfo(
                drive_path="/org/freedesktop/UDisks2/drives/nvme0",
                model="Samsung 990 PRO",
                smart=NvmeSmartAttributes(media_errors=3, percent_used=1, available_spare_percent=100),
                health=NvmeHealthAssessment(
                    classification="attention",
                    historical_media_errors_present=True,
                    notes=["Historical media_errors counter is 3"],
                ),
            )
        ],
        features={
            "mounts": FeatureCapability(feature="mounts", availability="available"),
            "nvme_smart": FeatureCapability(feature="nvme_smart", availability="available"),
        },
    )
    # 4. Security: SELinux permissive -> warning
    sec_perm = SecuritySnapshot(
        collected_at=FIXED_NOW,
        selinux=SelinuxStatusInfo(
            availability="available", enabled=True, mode="permissive", configured_mode="enforcing"
        ),
        audit=AuditVisibilityInfo(
            audit_service_availability="available",
            audit_record_visibility="permission_limited",
            avc_record_count=None,
        ),
        kernel_posture=KernelSecurityPostureInfo(lockdown_availability="available", lockdown_mode="none"),
        listener_summary=SecurityListenerSummary(),
    )
    # 5. Services: 1 failed system unit -> warning
    svcs_fail = ServicesSnapshot(
        collected_at=FIXED_NOW,
        system_manager=ManagerUnitsSummary(
            scope="system",
            availability="available",
            manager_state="degraded",
            failed_count=1,
            failed_units=[
                UnitDetailInfo(
                    name="demo.service",
                    unit_type="service",
                    scope="system",
                    load_state="loaded",
                    active_state="failed",
                    sub_state="failed",
                )
            ],
        ),
        user_manager=ManagerUnitsSummary(scope="user", availability="available", failed_count=0),
    )

    obs = [
        *normalize_hardware(hw_hot, _fresh()),
        *normalize_power(pwr_low, _fresh()),
        *normalize_storage(st_mix, _fresh()),
        *normalize_security(sec_perm, _fresh()),
        *normalize_services(svcs_fail, _fresh()),
    ]
    res = engine.evaluate(obs, evaluated_at=FIXED_NOW)

    assert res.overall_severity == "critical"
    assert res.domains["hardware"].severity == "critical"
    assert res.domains["power"].severity == "critical"
    assert any(
        f.rule_id == "power.battery.wear_moderate" and not f.is_incident_candidate
        for f in res.domains["power"].findings
    )
    assert any(
        f.rule_id == "storage.nvme.historical_errors"
        and f.severity == "attention"
        and not f.is_incident_candidate
        for f in res.domains["storage"].findings
    )
    assert any(
        f.rule_id == "storage.mount.critical_full" and f.severity == "critical"
        for f in res.domains["storage"].findings
    )
    assert res.domains["security"].severity == "warning"
    assert res.domains["services"].severity == "warning"
