"""Zero-divergence compatibility alias for the promoted canonical 7-tool MCP server.

In M1-E5.2, the verified 7-tool MCP composition was promoted into
`fedora_intelligence.mcp.server.FedoraIntelligenceMcpServer`. This module re-exports
the exact canonical class and factory so M1-E5.1 callers and canonical callers share
one single implementation with zero behavioral divergence.
"""

from __future__ import annotations

from fedora_intelligence.mcp.cli import main
from fedora_intelligence.mcp.server import (
    CANONICAL_MCP_TOOL_NAMES as M1E5_MCP_TOOL_NAMES,
)
from fedora_intelligence.mcp.server import (
    FedoraIntelligenceMcpServer as InvestigationMcpServer,
)
from fedora_intelligence.mcp.server import (
    create_mcp_server as create_m1e5_mcp_server,
)

__all__ = [
    "InvestigationMcpServer",
    "M1E5_MCP_TOOL_NAMES",
    "create_m1e5_mcp_server",
    "main",
]

if __name__ == "__main__":
    raise SystemExit(main())
