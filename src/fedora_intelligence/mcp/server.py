"""Thin strictly read-only MCP JSON-RPC 2.0 adapter (`fi-mcp`).

Shares 100% of tool schemas, input validation, redaction, and daemon communication with
`fedora_intelligence.conversational.ConversationalToolService` — zero duplicate logic.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from fedora_intelligence.conversational.schemas import ALL_TOOL_NAMES, TOOL_SCHEMAS
from fedora_intelligence.conversational.tools import ConversationalToolService

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "fi-mcp"
SERVER_VERSION = "0.1.0"


class FedoraIntelligenceMcpServer:
    """Strictly read-only MCP JSON-RPC 2.0 dispatcher over `ConversationalToolService`."""

    def __init__(self, service: ConversationalToolService | None = None) -> None:
        self._service = service if service is not None else ConversationalToolService()

    def list_tools(self) -> list[dict[str, Any]]:
        """Return MCP `tools/list` tool definitions derived directly from canonical `TOOL_SCHEMAS`."""
        tools: list[dict[str, Any]] = []
        for name in ALL_TOOL_NAMES:
            schema = TOOL_SCHEMAS[name]
            tools.append(
                {
                    "name": schema["name"],
                    "description": schema["description"],
                    "inputSchema": schema["parameters"],
                    "annotations": {
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                }
            )
        return tools

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request object and return a JSON-RPC 2.0 response."""
        req_id = request.get("id")
        method = request.get("method")
        raw_params = request.get("params")
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

        if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return self._jsonrpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request.")

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(tool_name, str) or not tool_name:
                return self._jsonrpc_error(req_id, -32602, "Missing or invalid tool 'name'.")
            result = self._service.execute(tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result, separators=(",", ":"))}],
                    "structuredContent": result,
                    "isError": not bool(result.get("ok", False)),
                },
            }

        return self._jsonrpc_error(req_id, -32601, f"Unsupported read-only MCP method: {method}")

    @staticmethod
    def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    def run_stdio(self) -> None:
        """Serve newline-delimited JSON-RPC 2.0 over stdin/stdout."""
        for line in sys.stdin:
            text = line.strip()
            if not text:
                continue
            try:
                req = json.loads(text)
            except json.JSONDecodeError:
                resp: dict[str, Any] | None = self._jsonrpc_error(None, -32700, "Parse error.")
            else:
                if not isinstance(req, dict):
                    resp = self._jsonrpc_error(None, -32600, "Invalid JSON-RPC request.")
                else:
                    resp = self.handle_jsonrpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
                sys.stdout.flush()


def main() -> None:
    FedoraIntelligenceMcpServer().run_stdio()


if __name__ == "__main__":
    main()
