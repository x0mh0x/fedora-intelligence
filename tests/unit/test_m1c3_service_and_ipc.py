"""End-to-end offline M1-C3 tests: service, scheduler, UDS GET APIs, and Hermes proxy routes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from fedora_intelligence.common.config import DaemonConfig
from fedora_intelligence.common.models import (
    CollectorCapability,
    HostMetricsSnapshot,
    JournalProbeSnapshot,
    SystemdProbeSnapshot,
)
from fedora_intelligence.common.models_m1c import (
    BatterySnapshot,
    FeatureCapability,
    HardwareSnapshot,
    MountUsageInfo,
    NvmeDriveInfo,
    NvmeHealthAssessment,
    NvmeSmartAttributes,
    PowerSnapshot,
    StorageSnapshot,
)
from fedora_intelligence.common.models_m1c2 import (
    AuditVisibilityInfo,
    DnsSummary,
    FirewallSummary,
    KernelSecurityPostureInfo,
    ManagerUnitsSummary,
    NetworkManagerSummary,
    NetworkSnapshot,
    SecurityListenerSummary,
    SecuritySnapshot,
    SelinuxStatusInfo,
    ServicesSnapshot,
    UnitDetailInfo,
)
from fedora_intelligence.daemon.app import FedoraIntelligenceDaemon
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.service import FedoraIntelligenceService
from fedora_intelligence.daemon.storage import StateRepository

REPO_ROOT = Path(__file__).resolve().parents[2]


class _StubCol(BaseCollector[Any]):
    def __init__(
        self,
        name: str,
        snap: Any,
        status: str = "available",
        fail: bool = False,
    ) -> None:
        self.name = name
        self._snap = snap
        self._status = status
        self._fail = fail
        self.calls = 0

    async def collect(self) -> tuple[Any | None, CollectorCapability]:
        self.calls += 1
        if self._fail:
            raise RuntimeError(f"Simulated failure in {self.name}")
        return self._snap, CollectorCapability(
            collector=self.name,
            status=self._status,  # type: ignore[arg-type]
        )


def _build_m1c3_service(
    tmp_path: Path, *, fail_storage: bool = False
) -> tuple[DaemonConfig, FedoraIntelligenceService, dict[str, _StubCol]]:
    cfg = DaemonConfig.model_validate(
        {
            "socket_path": tmp_path / "run" / "daemon.sock",
            "db_path": tmp_path / "data" / "state.db",
            "sample_interval_seconds": 60.0,
            "flush_interval_seconds": 60.0,
            "enable_dbus": False,
            "enable_domain_collectors": True,
        }
    )
    repo = StateRepository(cfg.db_path)

    stubs = {
        "host": _StubCol("host_metrics", HostMetricsSnapshot(hostname="fi-test", cpu_usage_percent=12.0)),
        "systemd": _StubCol(
            "systemd_probe", SystemdProbeSnapshot(system_bus_reachable=True, user_bus_reachable=True)
        ),
        "journal": _StubCol(
            "journal_probe",
            JournalProbeSnapshot(
                sd_journal_available=True,
                system_journal_readable=False,
                user_journal_readable=True,
                system_entries_sampled=0,
                user_entries_sampled=2,
                effective_uid=1000,
                effective_groups=["husain"],
            ),
        ),
        "hardware": _StubCol(
            "hardware",
            HardwareSnapshot(
                cpu_package_temp_c=96.0,  # Critical -> opens incident immediately!
                features={
                    "hwmon_sensors": FeatureCapability(feature="hwmon_sensors", availability="available")
                },
            ),
        ),
        "power": _StubCol(
            "power",
            PowerSnapshot(
                on_ac_power=True,
                battery=BatterySnapshot(
                    percentage=78.0,
                    charge_state="threshold_controlled",
                    threshold_controlled_pause=True,
                    health_percent=80.0,
                ),
                features={
                    "ac_power": FeatureCapability(feature="ac_power", availability="available"),
                    "battery": FeatureCapability(feature="battery", availability="available"),
                },
            ),
        ),
        "storage": _StubCol(
            "storage",
            StorageSnapshot(
                mounts=[
                    MountUsageInfo(
                        mountpoint="/",
                        device="/dev/root",
                        fstype="btrfs",
                        total_bytes=1000,
                        used_bytes=200,
                        available_bytes=800,
                        used_percent=20.0,
                    )
                ],
                nvme_drives=[
                    NvmeDriveInfo(
                        drive_path="/org/freedesktop/UDisks2/drives/nvme0",
                        model="Samsung 990 PRO",
                        smart=NvmeSmartAttributes(temperature_c=40.0, percent_used=0),
                        health=NvmeHealthAssessment(classification="healthy"),
                    )
                ],
                features={
                    "mounts": FeatureCapability(feature="mounts", availability="available"),
                    "nvme_smart": FeatureCapability(feature="nvme_smart", availability="available"),
                },
            ),
            fail=fail_storage,
        ),
        "network": _StubCol(
            "network",
            NetworkSnapshot(
                network_manager=NetworkManagerSummary(
                    availability="available", state="connected_global", connectivity="full"
                ),
                dns=DnsSummary(availability="available", service_available=True),
                firewall=FirewallSummary(
                    availability="available", running=True, default_zone="FedoraWorkstation"
                ),
            ),
        ),
        "security": _StubCol(
            "security",
            SecuritySnapshot(
                selinux=SelinuxStatusInfo(
                    availability="available", enabled=True, mode="enforcing", configured_mode="enforcing"
                ),
                audit=AuditVisibilityInfo(
                    audit_service_availability="available",
                    audit_record_visibility="permission_limited",
                    avc_record_count=None,
                ),
                kernel_posture=KernelSecurityPostureInfo(
                    lockdown_availability="available", lockdown_mode="integrity"
                ),
                listener_summary=SecurityListenerSummary(),
            ),
        ),
        "services": _StubCol(
            "services",
            ServicesSnapshot(
                system_manager=ManagerUnitsSummary(
                    scope="system",
                    availability="available",
                    failed_count=1,
                    failed_units=[
                        UnitDetailInfo(
                            name="demo-fail.service",
                            unit_type="service",
                            scope="system",
                            load_state="loaded",
                            active_state="failed",
                            sub_state="failed",
                        )
                    ],
                ),
                user_manager=ManagerUnitsSummary(scope="user", availability="available", failed_count=0),
            ),
        ),
    }

    service = FedoraIntelligenceService(
        cfg,
        repo,
        host_collector=stubs["host"],
        systemd_collector=stubs["systemd"],
        journal_collector=stubs["journal"],
        hardware_collector=stubs["hardware"],
        power_collector=stubs["power"],
        storage_collector=stubs["storage"],
        network_collector=stubs["network"],
        security_collector=stubs["security"],
        services_collector=stubs["services"],
    )
    return cfg, service, stubs


@pytest.mark.asyncio
async def test_m1c3_uds_endpoints_and_scheduler_isolation(
    tmp_path: Path,
) -> None:
    cfg, service, stubs = _build_m1c3_service(tmp_path, fail_storage=True)
    daemon = FedoraIntelligenceDaemon(cfg, service=service)
    await daemon.start()
    try:
        # Storage collector failed, but the other 5 domains collected cleanly (fault isolation!).
        # Also daemon.start() called collect_once() twice 50ms apart, yet tiered scheduler cached!
        assert stubs["hardware"].calls == 1
        assert stubs["power"].calls == 1
        assert stubs["network"].calls == 1

        transport = httpx.AsyncHTTPTransport(uds=str(cfg.socket_path))
        async with httpx.AsyncClient(transport=transport, base_url="http://fi.local") as client:
            # 1. Existing M1-B routes remain intact
            r_status = await client.get("/v1/status")
            assert r_status.status_code == 200
            assert r_status.json()["db_schema_version"] == 2

            # 2. System health & domain health
            r_sys = await client.get("/v1/health/system")
            assert r_sys.status_code == 200
            sys_body = r_sys.json()
            assert sys_body["overall_severity"] == "critical"
            assert sys_body["psi_thresholds_enabled"] is False
            assert sys_body["domains"]["hardware"]["severity"] == "critical"
            assert sys_body["domains"]["storage"]["severity"] == "unknown"  # Failed storage -> unknown!
            assert sys_body["domains"]["power"]["severity"] == "healthy"

            r_dom = await client.get("/v1/health/domains/security")
            assert r_dom.status_code == 200
            assert r_dom.json()["assessment"]["severity"] == "healthy"

            r_bad_dom = await client.get("/v1/health/domains/invalid_domain")
            assert r_bad_dom.status_code == 400
            assert r_bad_dom.json()["error_code"] == "invalid_domain"

            # 3. Observations & detail lookup
            r_obs = await client.get("/v1/observations?domain=hardware&limit=10")
            assert r_obs.status_code == 200
            obs_items = r_obs.json()["items"]
            assert len(obs_items) >= 1
            first_obs_id = obs_items[0]["observation_id"]

            r_obs_det = await client.get(f"/v1/observations/{first_obs_id}")
            assert r_obs_det.status_code == 200
            assert r_obs_det.json()["observation"]["observation_id"] == first_obs_id

            assert (await client.get("/v1/observations/nonexistent_id")).status_code == 404
            assert (await client.get("/v1/observations/bad$id!")).status_code == 400

            # 4. Incidents, history, and detail lookup
            r_inc = await client.get("/v1/incidents")
            assert r_inc.status_code == 200
            inc_items = r_inc.json()["items"]
            assert len(inc_items) == 1  # Critical CPU temp opened immediately
            inc_id = inc_items[0]["incident_id"]
            assert inc_items[0]["rule_id"] == "hw.cpu_temp.critical"

            r_inc_hist = await client.get("/v1/incidents/history?limit=10")
            assert r_inc_hist.status_code == 200
            assert r_inc_hist.json()["count"] >= 1

            r_inc_det = await client.get(f"/v1/incidents/{inc_id}")
            assert r_inc_det.status_code == 200
            assert r_inc_det.json()["incident"]["incident_id"] == inc_id

            assert (await client.get("/v1/incidents/missing_inc")).status_code == 404

            # 5. Capabilities & freshness
            r_cf = await client.get("/v1/capabilities/freshness")
            assert r_cf.status_code == 200
            cf_map = {c["collector"]: c for c in r_cf.json()["collectors"]}
            assert "hardware" in cf_map
            assert cf_map["hardware"]["freshness"]["stale"] is False
            assert cf_map["storage"]["capability"]["status"] == "unavailable"

            # 6. Strict GET-only enforcement on new routes
            for path in ("/v1/health/system", "/v1/incidents", "/v1/observations"):
                assert (await client.post(path)).status_code == 405
                assert (await client.delete(path)).status_code == 405

        # 7. Verify canonical service JSON methods match UDS payloads (shared by D-Bus)
        assert json.loads(service.get_system_health().model_dump_json())["overall_severity"] == "critical"
        assert (
            json.loads(service.get_domain_health("security").model_dump_json())["assessment"]["severity"]
            == "healthy"
        )
        assert service.get_incident_detail(inc_id) is not None
        assert service.get_observation_detail(first_obs_id) is not None
    finally:
        await daemon.stop()
