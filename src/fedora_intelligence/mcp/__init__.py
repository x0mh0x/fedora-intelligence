"""Canonical strictly read-only 7-tool MCP server (`fi-mcp`)."""

from fedora_intelligence.mcp.server import (
    CANONICAL_MCP_TOOL_NAMES,
    FedoraIntelligenceMcpServer,
    create_mcp_server,
)

__all__ = [
    "CANONICAL_MCP_TOOL_NAMES",
    "FedoraIntelligenceMcpServer",
    "create_mcp_server",
]
