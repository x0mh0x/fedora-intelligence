"""Fedora Intelligence — Hermes Desktop Plugin Backend API (M1-A Read-Only Proof).

Mounted by Hermes Gateway at /api/plugins/fedora-intelligence/*.
Runs inside Hermes's isolated Python 3.14.9 runtime using only Hermes-bundled
libraries (fastapi, asyncio, stdlib).

Contract: STRUCTURALLY READ-ONLY (GET + read-only WebSocket server push only).
Zero POST, PUT, PATCH, or DELETE routes exist in production plugin_api.py.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

PLUGIN_ID = "fedora-intelligence"
PLUGIN_VERSION = "0.1.0"
HEARTBEAT_INTERVAL_SECONDS = 5.0

router = APIRouter()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _emit_probe_broadcast(payload: dict[str, Any]) -> None:
    """Emit a scoped global plugin event when running inside Hermes Gateway."""
    try:
        from hermes_cli.plugin_events import broadcast_plugin_event
    except ImportError:
        return
    broadcast_plugin_event(PLUGIN_ID, "probe.tick", payload)


@router.get("/ping")
async def ping() -> dict[str, Any]:
    """Strictly read-only health & authentication proof endpoint."""
    return {
        "ok": True,
        "plugin": PLUGIN_ID,
        "version": PLUGIN_VERSION,
        "mode": "read_only",
        "stage": "M1-A",
        "timestamp": _utc_now_iso(),
    }


@router.websocket("/events")
async def events(websocket: WebSocket) -> None:
    """Strictly read-only server-push live event stream (M1-A heartbeat probe).

    Emits an immediate tick on connect and passive ticks every 5 seconds while
    connected, also broadcasting `plugin.fedora-intelligence.probe.tick` on the
    Hermes global plugin event bus so both `ctx.socket` and `ctx.onEvent` paths
    are verified live without any mutating HTTP endpoint.
    """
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
