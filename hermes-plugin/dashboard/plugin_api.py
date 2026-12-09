"""Fedora Intelligence — Hermes Desktop Plugin Backend API (M1-A / M1-B Thin Read-Only Proxy).

Mounted by Hermes Gateway at /api/plugins/fedora-intelligence/*.
Runs inside Hermes's isolated Python 3.14.9 runtime using ONLY Hermes-bundled
libraries (fastapi, httpx, asyncio, stdlib).

Contract:
- STRUCTURALLY READ-ONLY (GET + read-only WebSocket server push only).
- Zero POST, PUT, PATCH, or DELETE routes exist in production plugin_api.py.
- Zero OS diagnostic business logic lives here; all system intelligence is owned
  by the canonical fi-daemon service over $XDG_RUNTIME_DIR/fedora-intelligence/daemon.sock.
"""

from __future__ import annotations

import asyncio
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

PLUGIN_ID = "fedora-intelligence"
PLUGIN_VERSION = "0.1.0"
HEARTBEAT_INTERVAL_SECONDS = 5.0
DAEMON_REQUEST_TIMEOUT_SECONDS = 1.5

_ALLOWED_DOMAINS = frozenset({"hardware", "power", "storage", "network", "security", "services"})
_ALLOWED_INCIDENT_STATUSES = frozenset({"active", "acknowledged", "resolved"})
_ALLOWED_SEVERITIES = frozenset({"healthy", "info", "attention", "warning", "critical", "unknown"})
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")

router = APIRouter()


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _daemon_socket_path() -> Path:
    if override := os.environ.get("FI_SOCKET_PATH"):
        return Path(override)
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime:
        return Path(xdg_runtime) / "fedora-intelligence" / "daemon.sock"
    return Path(f"/run/user/{os.getuid()}") / "fedora-intelligence" / "daemon.sock"


def _emit_probe_broadcast(payload: dict[str, Any]) -> None:
    """Emit a scoped global plugin event when running inside Hermes Gateway."""
    try:
        from hermes_cli.plugin_events import broadcast_plugin_event
    except ImportError:
        return
    broadcast_plugin_event(PLUGIN_ID, "probe.tick", payload)


async def _fetch_daemon_json(path: str) -> tuple[int, dict[str, Any]]:
    """Thin strictly read-only GET proxy over fi-daemon's private AF_UNIX socket."""
    sock_path = _daemon_socket_path()
    if not sock_path.exists():
        return 503, {
            "daemon_online": False,
            "error_code": "daemon_offline",
            "message": "fi-daemon socket is not present",
            "socket_path": str(sock_path),
        }

    transport = httpx.AsyncHTTPTransport(uds=str(sock_path))
    try:
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://fi-daemon.local",
            timeout=DAEMON_REQUEST_TIMEOUT_SECONDS,
        ) as client:
            resp = await client.get(path)
            try:
                data = resp.json()
            except ValueError:
                return 502, {
                    "daemon_online": False,
                    "error_code": "invalid_daemon_response",
                    "message": "fi-daemon returned non-JSON response",
                }
            if not isinstance(data, dict):
                return 502, {
                    "daemon_online": False,
                    "error_code": "invalid_daemon_response",
                    "message": "fi-daemon returned unexpected JSON root type",
                }
            return resp.status_code, data
    except (httpx.HTTPError, OSError) as exc:
        return 503, {
            "daemon_online": False,
            "error_code": "daemon_unreachable",
            "message": f"Unable to reach fi-daemon: {exc}",
        }


@router.get("/ping")
async def ping() -> dict[str, Any]:
    """Strictly read-only health & authentication proof endpoint (M1-A compatible)."""
    status_code, daemon_data = await _fetch_daemon_json("/v1/status")
    if status_code == 200:
        daemon_summary: dict[str, Any] = {
            "online": True,
            "status": daemon_data.get("status"),
            "api_version": daemon_data.get("api_version"),
            "mode": daemon_data.get("mode"),
            "stage": daemon_data.get("stage"),
        }
    else:
        daemon_summary = {
            "online": False,
            "reason": daemon_data.get("error_code", "daemon_unreachable"),
        }
    return {
        "ok": True,
        "plugin": PLUGIN_ID,
        "version": PLUGIN_VERSION,
        "mode": "read_only",
        "stage": "M1-A",
        "timestamp": _utc_now_iso(),
        "daemon": daemon_summary,
    }


@router.get("/daemon/status")
async def daemon_status() -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/status."""
    code, data = await _fetch_daemon_json("/v1/status")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/overview")
async def daemon_overview() -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/overview."""
    code, data = await _fetch_daemon_json("/v1/overview")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/capabilities")
async def daemon_capabilities() -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/capabilities."""
    code, data = await _fetch_daemon_json("/v1/capabilities")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/probes/journal")
async def daemon_journal_probe() -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/probes/journal."""
    code, data = await _fetch_daemon_json("/v1/probes/journal")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/capabilities/freshness")
async def daemon_capabilities_freshness() -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/capabilities/freshness."""
    code, data = await _fetch_daemon_json("/v1/capabilities/freshness")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/health/system")
async def daemon_health_system() -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/health/system."""
    code, data = await _fetch_daemon_json("/v1/health/system")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/health/domains/{domain}")
async def daemon_health_domain(domain: str) -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/health/domains/{domain} (allowlisted)."""
    if domain not in _ALLOWED_DOMAINS:
        return JSONResponse(
            status_code=400,
            content={"error_code": "invalid_domain", "message": f"Unsupported domain: {domain}"},
        )
    code, data = await _fetch_daemon_json(f"/v1/health/domains/{domain}")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/observations")
async def daemon_observations(
    domain: str | None = Query(default=None),
    feature: str | None = Query(default=None, max_length=128),
    limit: int = Query(default=100, ge=1, le=500),
) -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/observations."""
    params: dict[str, Any] = {"limit": limit}
    if domain is not None:
        if domain not in _ALLOWED_DOMAINS:
            return JSONResponse(
                status_code=400,
                content={"error_code": "invalid_domain", "message": f"Unsupported domain: {domain}"},
            )
        params["domain"] = domain
    if feature is not None:
        params["feature"] = feature
    code, data = await _fetch_daemon_json(f"/v1/observations?{urlencode(params)}")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/observations/{observation_id}")
async def daemon_observation_detail(observation_id: str) -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/observations/{observation_id}."""
    if not _SAFE_ID_RE.match(observation_id):
        return JSONResponse(
            status_code=400,
            content={"error_code": "invalid_id", "message": "Invalid observation identifier"},
        )
    code, data = await _fetch_daemon_json(f"/v1/observations/{observation_id}")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/incidents")
async def daemon_incidents(
    domain: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/incidents."""
    params: dict[str, Any] = {"limit": limit}
    if domain is not None:
        if domain not in _ALLOWED_DOMAINS:
            return JSONResponse(
                status_code=400,
                content={"error_code": "invalid_domain", "message": f"Unsupported domain: {domain}"},
            )
        params["domain"] = domain
    if severity is not None:
        if severity not in _ALLOWED_SEVERITIES:
            return JSONResponse(
                status_code=400,
                content={"error_code": "invalid_severity", "message": f"Unsupported severity: {severity}"},
            )
        params["severity"] = severity
    code, data = await _fetch_daemon_json(f"/v1/incidents?{urlencode(params)}")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/incidents/history")
async def daemon_incidents_history(
    domain: str | None = Query(default=None),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/incidents/history."""
    params: dict[str, Any] = {"limit": limit}
    if domain is not None:
        if domain not in _ALLOWED_DOMAINS:
            return JSONResponse(
                status_code=400,
                content={"error_code": "invalid_domain", "message": f"Unsupported domain: {domain}"},
            )
        params["domain"] = domain
    if status is not None:
        if status not in _ALLOWED_INCIDENT_STATUSES:
            return JSONResponse(
                status_code=400,
                content={"error_code": "invalid_status", "message": f"Unsupported status: {status}"},
            )
        params["status"] = status
    if severity is not None:
        if severity not in _ALLOWED_SEVERITIES:
            return JSONResponse(
                status_code=400,
                content={"error_code": "invalid_severity", "message": f"Unsupported severity: {severity}"},
            )
        params["severity"] = severity
    code, data = await _fetch_daemon_json(f"/v1/incidents/history?{urlencode(params)}")
    return JSONResponse(status_code=code, content=data)


@router.get("/daemon/incidents/{incident_id}")
async def daemon_incident_detail(incident_id: str) -> JSONResponse:
    """Thin read-only proxy to fi-daemon GET /v1/incidents/{incident_id}."""
    if not _SAFE_ID_RE.match(incident_id):
        return JSONResponse(
            status_code=400,
            content={"error_code": "invalid_id", "message": "Invalid incident identifier"},
        )
    code, data = await _fetch_daemon_json(f"/v1/incidents/{incident_id}")
    return JSONResponse(status_code=code, content=data)


@router.websocket("/events")
async def events(websocket: WebSocket) -> None:
    """Strictly read-only server-push live event stream (M1-A compatible heartbeat)."""
    await websocket.accept()
    seq = 0
    try:
        while True:
            seq += 1
            frame: dict[str, Any] = {
                "type": "probe.tick",
                "plugin": PLUGIN_ID,
                "mode": "read_only",
                "seq": seq,
                "timestamp": _utc_now_iso(),
            }
            await websocket.send_json(frame)
            _emit_probe_broadcast(frame)
            await asyncio.sleep(HEARTBEAT_INTERVAL_SECONDS)
    except (WebSocketDisconnect, asyncio.CancelledError):
        return
