"""End-to-end integration tests: fi-daemon <-> AF_UNIX <-> thin plugin_api proxy."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import httpx
import pytest

from fedora_intelligence.common.config import DaemonConfig
from fedora_intelligence.common.models import (
    CollectorCapability,
    HostMetricsSnapshot,
    JournalProbeSnapshot,
    SystemdProbeSnapshot,
)
from fedora_intelligence.daemon.app import FedoraIntelligenceDaemon
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.service import FedoraIntelligenceService
from fedora_intelligence.daemon.storage import StateRepository

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_API_PATH = REPO_ROOT / "hermes-plugin" / "dashboard" / "plugin_api.py"


class _StubHost(BaseCollector[HostMetricsSnapshot]):
    name = "host_metrics"

    async def collect(self) -> tuple[HostMetricsSnapshot | None, CollectorCapability]:
        return (
            HostMetricsSnapshot(
                hostname="fedora-int", os_pretty_name="Fedora Linux 45", cpu_usage_percent=8.5
            ),
            CollectorCapability(collector=self.name, status="available", available_features=["meminfo"]),
        )


class _StubSystemd(BaseCollector[SystemdProbeSnapshot]):
    name = "systemd_probe"

    async def collect(self) -> tuple[SystemdProbeSnapshot | None, CollectorCapability]:
        return (
            SystemdProbeSnapshot(
                system_bus_reachable=True,
                user_bus_reachable=True,
                system_state="running",
                failed_system_units_count=0,
                failed_user_units_count=0,
            ),
            CollectorCapability(collector=self.name, status="available", available_features=["system_bus"]),
        )


class _StubJournal(BaseCollector[JournalProbeSnapshot]):
    name = "journal_probe"

    async def collect(self) -> tuple[JournalProbeSnapshot | None, CollectorCapability]:
        return (
            JournalProbeSnapshot(
                sd_journal_available=True,
                system_journal_readable=True,
                user_journal_readable=True,
                system_entries_sampled=3,
                user_entries_sampled=3,
                effective_uid=1000,
                effective_groups=["husain", "wheel"],
            ),
            CollectorCapability(
                collector=self.name, status="available", available_features=["system_journal"]
            ),
        )


@pytest.mark.asyncio
async def test_uds_and_service_layer_canonical_parity(tmp_path: Path) -> None:
    """Verify UDS responses match canonical FedoraIntelligenceService schemas identically."""
    cfg = DaemonConfig(
        socket_path=tmp_path / "run" / "daemon.sock",
        db_path=tmp_path / "data" / "state.db",
        sample_interval_seconds=60.0,
        flush_interval_seconds=60.0,
        enable_dbus=False,
    )
    repo = StateRepository(cfg.db_path)
    service = FedoraIntelligenceService(
        cfg,
        repo,
        host_collector=_StubHost(),
        systemd_collector=_StubSystemd(),
        journal_collector=_StubJournal(),
    )
    daemon = FedoraIntelligenceDaemon(cfg, service=service)
    await daemon.start()
    try:
        transport = httpx.AsyncHTTPTransport(uds=str(cfg.socket_path))
        async with httpx.AsyncClient(transport=transport, base_url="http://fi.local") as client:
            uds_overview = (await client.get("/v1/overview")).json()
            direct_overview = service.get_overview().model_dump(mode="json")
            assert uds_overview["host_metrics"] == direct_overview["host_metrics"]
            assert uds_overview["systemd_probe"] == direct_overview["systemd_probe"]
            assert uds_overview["journal_probe"] == direct_overview["journal_probe"]
            assert uds_overview["capabilities"] == direct_overview["capabilities"]

            uds_caps = (await client.get("/v1/capabilities")).json()
            direct_caps = service.get_capabilities().model_dump(mode="json")
            assert uds_caps["collectors"] == direct_caps["collectors"]
    finally:
        await daemon.stop()


@pytest.mark.asyncio
async def test_plugin_api_proxy_handles_daemon_offline_and_online(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify thin plugin_api proxy reports 503 when offline and 200 when fi-daemon runs."""
    try:
        import fastapi  # noqa: F401
    except ImportError:
        pytest.skip("fastapi only installed in Hermes Python 3.14.9 runtime")

    sock_path = tmp_path / "run" / "daemon.sock"
    monkeypatch.setenv("FI_SOCKET_PATH", str(sock_path))

    spec = importlib.util.spec_from_file_location("fi_int_plugin_api", PLUGIN_API_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fi_int_plugin_api"] = mod
    spec.loader.exec_module(mod)

    # Offline check
    code_off, data_off = await mod._fetch_daemon_json("/v1/status")
    assert code_off == 503
    assert data_off["daemon_online"] is False

    # Online check
    cfg = DaemonConfig(
        socket_path=sock_path,
        db_path=tmp_path / "data" / "state.db",
        sample_interval_seconds=60.0,
        flush_interval_seconds=60.0,
        enable_dbus=False,
    )
    repo = StateRepository(cfg.db_path)
    service = FedoraIntelligenceService(
        cfg,
        repo,
        host_collector=_StubHost(),
        systemd_collector=_StubSystemd(),
        journal_collector=_StubJournal(),
    )
    daemon = FedoraIntelligenceDaemon(cfg, service=service)
    await daemon.start()
    try:
        code_on, data_on = await mod._fetch_daemon_json("/v1/status")
        assert code_on == 200
        assert data_on["status"] == "healthy"
        assert data_on["mode"] == "read_only"
    finally:
        await daemon.stop()
