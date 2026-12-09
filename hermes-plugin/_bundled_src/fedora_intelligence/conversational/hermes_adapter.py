"""Thin Hermes Agent 1.0 plugin tool registration adapter.

Delegates 100% of schema definitions and read-only execution to
`fedora_intelligence.conversational.tools.ConversationalToolService`.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from fedora_intelligence.conversational.client import ReadOnlyDaemonClient
from fedora_intelligence.conversational.schemas import (
    ALL_TOOL_NAMES,
    TOOL_SCHEMAS,
    TOOLSET_NAME,
)
from fedora_intelligence.conversational.tools import ConversationalToolService

_TOOL_EMOJI = "\U0001f5a5\ufe0f"  # desktop computer


def _make_hermes_handler(service: ConversationalToolService, tool_name: str) -> Callable[..., str]:
    """Build a synchronous Hermes tool handler returning canonical compact JSON."""

    def _handler(args: dict[str, Any], **_kwargs: Any) -> str:
        result = service.execute(tool_name, args)
        return json.dumps(result, separators=(",", ":"), sort_keys=False)

    _handler.__name__ = f"handle_{tool_name}"
    return _handler


def register_hermes_tools(
    ctx: Any,
    *,
    service: ConversationalToolService | None = None,
) -> list[str]:
    """Register all six read-only Fedora Intelligence tools on a Hermes `PluginContext`."""
    svc = service if service is not None else ConversationalToolService(ReadOnlyDaemonClient())

    def _check_available() -> bool:
        # Keep tools discoverable whenever the daemon client can be invoked; when offline,
        # tool execution returns a clear structured `daemon_offline` envelope.
        return True

    registered: list[str] = []
    for tool_name in ALL_TOOL_NAMES:
        schema = TOOL_SCHEMAS[tool_name]
        ctx.register_tool(
            name=tool_name,
            toolset=TOOLSET_NAME,
            schema=schema,
            handler=_make_hermes_handler(svc, tool_name),
            check_fn=_check_available,
            is_async=False,
            description=str(schema["description"]),
            emoji=_TOOL_EMOJI,
            override=False,
        )
        registered.append(tool_name)
    return registered
