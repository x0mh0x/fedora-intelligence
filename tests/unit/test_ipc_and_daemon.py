"""Tests for fi-daemon lifecycle, AF_UNIX IPC security/validation, timeouts, and SSE."""

from __future__ import annotations

import asyncio
import json
import socket
import stat
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from fedora_intelligence.common.config import DaemonConfig
from fedora_intelligence.common.models import (
    CollectorCapability,
    HostMetricsSnapshot,
    JournalProbeSnapshot,
    PeerIdentity,
    SystemdProbeSnapshot,
)
from fedora_intelligence.daemon.app import FedoraIntelligenceDaemon
from fedora_intelligence.daemon.collectors.base import BaseCollector
from fedora_intelligence.daemon.ipc.uds_server import UnixSocketIpcServer
from fedora_intelligence.daemon.service import FedoraIntelligenceService
from fedora_intelligence.daemon.storage import StateRepository


class _FakeHostCollector(BaseCollector[HostMetricsSnapshot]):
    name = "host_metrics"

    async def collect(self) -> tuple[HostMetricsSnapshot | None, CollectorCapability]:
        return (
            HostMetricsSnapshot(
                hostname="test-fedora",
                os_pretty_name="Fedora Linux 45",
                cpu_usage_percent=14.2,
                load_avg_1m=0.55,
                mem_total_bytes=16_000_000_000,
                mem_available_bytes=10_000_000_000,
                mem_used_percent=37.5,
            ),
            CollectorCapability(
                collector=self.name,
                status="available",
                available_features=["meminfo", "cpu_usage"],
            ),
        )


class _FakeSystemdCollector(BaseCollector[SystemdProbeSnapshot]):
    name = "systemd_probe"

    async def collect(self) -> tuple[SystemdProbeSnapshot | None, CollectorCapability]:
        return (
            SystemdProbeSnapshot(
                system_bus_reachable=True,
                user_bus_reachable=True,
                system_state="running",
                failed_system_units_count=0,
                failed_user_units_count=0,
                hermes_gateway_active_state="active",
                hermes_gateway_sub_state="running",
            ),
            CollectorCapability(
                collector=self.name,
                status="available",
                available_features=["system_bus", "user_bus"],
            ),
        )


class _FakeJournalCollector(BaseCollector[JournalProbeSnapshot]):
    name = "journal_probe"

    async def collect(self) -> tuple[JournalProbeSnapshot | None, CollectorCapability]:
        return (
            JournalProbeSnapshot(
                sd_journal_available=True,
                system_journal_readable=False,
                user_journal_readable=True,
                system_entries_sampled=0,
                user_entries_sampled=3,
                effective_uid=1000,
                effective_groups=["husain"],
            ),
            CollectorCapability(
                collector=self.name,
                status="degraded",
                reason="System journal unavailable",
                missing_permissions=["systemd-journal/wheel"],
                available_features=["user_journal"],
                unavailable_features=["system_journal"],
            ),
        )


def _make_config(tmp_path: Path, **overrides: object) -> DaemonConfig:
    params: dict[str, object] = {
        "socket_path": tmp_path / "run" / "daemon.sock",
        "db_path": tmp_path / "data" / "state.db",
        "sample_interval_seconds": 60.0,
        "flush_interval_seconds": 60.0,
        "ipc_read_timeout_seconds": 1.0,
        "enable_dbus": False,
    }
    params.update(overrides)
    return DaemonConfig.model_validate(params)


@pytest.mark.asyncio
async def test_daemon_startup_shutdown_permissions_and_endpoints(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    repo = StateRepository(cfg.db_path)
    service = FedoraIntelligenceService(
        cfg,
        repo,
        host_collector=_FakeHostCollector(),
        systemd_collector=_FakeSystemdCollector(),
        journal_collector=_FakeJournalCollector(),
    )
    daemon = FedoraIntelligenceDaemon(cfg, service=service)
    await daemon.start()
    try:
        assert cfg.socket_path.exists()
        assert stat.S_ISSOCK(cfg.socket_path.lstat().st_mode)
        assert stat.S_IMODE(cfg.socket_path.lstat().st_mode) == 0o600
        assert stat.S_IMODE(cfg.socket_path.parent.stat().st_mode) == 0o700

        transport = httpx.AsyncHTTPTransport(uds=str(cfg.socket_path))
        async with httpx.AsyncClient(transport=transport, base_url="http://fi.local") as client:
            r_status = await client.get("/v1/status")
            assert r_status.status_code == 200
            status_body = r_status.json()
            assert status_body["api_version"] == "v1"
            assert status_body["mode"] == "read_only"
            assert status_body["stage"] == "M1-B"
            assert status_body["db_wal_mode"] is True
            assert status_body["status"] == "degraded"  # Fake journal is degraded

            r_overview = await client.get("/v1/overview")
            assert r_overview.status_code == 200
            ov = r_overview.json()
            assert ov["host_metrics"]["hostname"] == "test-fedora"
            assert ov["systemd_probe"]["system_state"] == "running"
            assert ov["journal_probe"]["user_journal_readable"] is True

            r_caps = await client.get("/v1/capabilities")
            assert r_caps.status_code == 200
            assert len(r_caps.json()["collectors"]) == 3

            r_hist = await client.get("/v1/metrics/history?limit=10")
            assert r_hist.status_code == 200
            assert r_hist.json()["count"] >= 1

            r_jrn = await client.get("/v1/probes/journal")
            assert r_jrn.status_code == 200
            assert r_jrn.json()["capability"]["status"] == "degraded"

            # Strict read-only enforcement: POST / PUT / DELETE all rejected with 405
            for verb in ("POST", "PUT", "DELETE", "PATCH"):
                resp = await client.request(verb, "/v1/status")
                assert resp.status_code == 405
                assert resp.json()["error_code"] == "method_not_allowed"

            # Unknown route -> 404
            r_404 = await client.get("/v1/does-not-exist")
            assert r_404.status_code == 404
            assert r_404.json()["error_code"] == "not_found"

            # Strict query parameter validation -> 400
            r_bad_limit = await client.get("/v1/metrics/history?limit=99999")
            assert r_bad_limit.status_code == 400
            assert r_bad_limit.json()["error_code"] == "validation_error"

            r_extra_param = await client.get("/v1/metrics/history?limit=5&injected=1")
            assert r_extra_param.status_code == 400
            assert r_extra_param.json()["error_code"] == "validation_error"

            r_unexpected_q = await client.get("/v1/status?foo=bar")
            assert r_unexpected_q.status_code == 400

            # Live SSE stream delivers initial daemon.status event
            async with client.stream("GET", "/v1/events") as stream:
                assert stream.status_code == 200
                lines: list[str] = []
                async for line in stream.aiter_lines():
                    lines.append(line)
                    if line.startswith("data: "):
                        payload = json.loads(line[len("data: ") :])
                        assert payload["type"] == "daemon.status"
                        assert payload["mode"] == "read_only"
                        break
    finally:
        await daemon.stop()

    # Clean socket cleanup on shutdown
    assert not cfg.socket_path.exists()


@pytest.mark.asyncio
async def test_ipc_rejects_unauthorized_peer_uid(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    repo = StateRepository(cfg.db_path)
    repo.initialize()
    service = FedoraIntelligenceService(
        cfg,
        repo,
        host_collector=_FakeHostCollector(),
        systemd_collector=_FakeSystemdCollector(),
        journal_collector=_FakeJournalCollector(),
    )
    await service.collect_once()
    server = UnixSocketIpcServer(service, allowed_uid=99999)  # Mismatch with real peer UID
    await server.start()
    try:
        transport = httpx.AsyncHTTPTransport(uds=str(cfg.socket_path))
        async with httpx.AsyncClient(transport=transport, base_url="http://fi.local") as client:
            resp = await client.get("/v1/status")
            assert resp.status_code == 403
            assert resp.json()["error_code"] == "unauthorized_peer"
    finally:
        await server.stop()
        repo.close()


@pytest.mark.asyncio
async def test_ipc_malformed_oversized_and_timeout_handling(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, ipc_read_timeout_seconds=0.5, ipc_max_request_bytes=1024)
    repo = StateRepository(cfg.db_path)
    repo.initialize()
    service = FedoraIntelligenceService(
        cfg,
        repo,
        host_collector=_FakeHostCollector(),
        systemd_collector=_FakeSystemdCollector(),
        journal_collector=_FakeJournalCollector(),
    )
    await service.collect_once()
    server = UnixSocketIpcServer(service)
    await server.start()
    try:
        # 1. Malformed HTTP request line -> 400
        reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path))
        writer.write(b"NOT_A_VALID_HTTP_LINE\r\n\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=2.0)
        writer.close()
        await writer.wait_closed()
        assert b"400 Bad Request" in raw

        # 2. Oversized header -> 431
        reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path))
        writer.write(b"GET /v1/status HTTP/1.1\r\nX-Pad: " + b"A" * 2048 + b"\r\n\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=2.0)
        writer.close()
        await writer.wait_closed()
        assert b"431 Request Header Fields Too Large" in raw

        # 3. Slowloris / timeout -> 408
        reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path))
        writer.write(b"GET /v1/status HTTP/1.1\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=2.5)
        writer.close()
        await writer.wait_closed()
        assert b"408 Request Timeout" in raw
    finally:
        await server.stop()
        repo.close()


@pytest.mark.asyncio
async def test_socket_stale_recovery_and_non_socket_refusal(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    cfg.socket_path.parent.mkdir(parents=True, exist_ok=True)
    # 1. Refuse to overwrite a regular file
    cfg.socket_path.write_text("do not clobber", encoding="utf-8")

    repo = StateRepository(cfg.db_path)
    repo.initialize()
    service = FedoraIntelligenceService(cfg, repo)
    server = UnixSocketIpcServer(service)
    try:
        with pytest.raises(RuntimeError, match="non-socket"):
            await server.start()
        cfg.socket_path.unlink()

        # 2. Recover cleanly from a stale AF_UNIX socket left by a crashed process
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(str(cfg.socket_path))
        stale.close()
        assert cfg.socket_path.exists()

        await server.start()
        assert cfg.socket_path.exists()
    finally:
        await server.stop()
        repo.close()


@pytest.mark.asyncio
async def test_daemon_refuses_running_as_root(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    daemon = FedoraIntelligenceDaemon(cfg)
    with patch("os.geteuid", return_value=0), pytest.raises(RuntimeError, match="refuses to run as root"):
        await daemon.start()


@pytest.mark.asyncio
async def test_peer_identity_model_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        PeerIdentity.model_validate({"pid": 1, "uid": 1000, "gid": 1000, "extra": True})
