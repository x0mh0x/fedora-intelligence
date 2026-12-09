"""Isolated future-ready Hermes & MCP adapter helpers for `fi_investigate` (M1-E3).

NOT wired into `hermes-plugin/__init__.py`, `hermes-plugin/plugin.yaml`, or `fi-mcp`
during M1-E3. Live activation is deferred to a separate explicitly authorized milestone.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from fedora_intelligence.conversational.m1e3.schemas import (
    INVESTIGATE_TOOL_SCHEMA,
    TOOL_INVESTIGATE,
)
from fedora_intelligence.conversational.m1e3.service import InvestigationService
from fedora_intelligence.conversational.schemas import TOOLSET_NAME

_TOOL_EMOJI = "\U0001f50d"  # magnifying glass


def _make_handler(service: InvestigationService) -> Callable[..., str]:
    def _handle_fi_investigate(args: dict[str, Any], **_kwargs: Any) -> str:
        result = service.investigate(args)
        return json.dumps(result, separators=(",", ":"), sort_keys=False)

    return _handle_fi_investigate


def register_m1e3_hermes_tool(
    ctx: Any,
    *,
    service: InvestigationService | None = None,
) -> str:
    """Register `fi_investigate` on a Hermes `PluginContext` with `override=False` (isolated helper)."""
    svc = service if service is not None else InvestigationService()

    def _check_available() -> bool:
        return True

    ctx.register_tool(
        name=TOOL_INVESTIGATE,
        toolset=TOOLSET_NAME,
        schema=INVESTIGATE_TOOL_SCHEMA,
        handler=_make_handler(svc),
        check_fn=_check_available,
        is_async=False,
        description=str(INVESTIGATE_TOOL_SCHEMA["description"]),
        emoji=_TOOL_EMOJI,
        override=False,
    )
    return TOOL_INVESTIGATE


def build_m1e3_mcp_tool_definition() -> dict[str, Any]:
    """Return a strictly read-only MCP tool definition for `fi_investigate` (not yet registered)."""
    return {
        "name": INVESTIGATE_TOOL_SCHEMA["name"],
        "description": INVESTIGATE_TOOL_SCHEMA["description"],
        "inputSchema": INVESTIGATE_TOOL_SCHEMA["parameters"],
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    }
