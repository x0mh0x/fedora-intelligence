"""Canonical strictly read-only 7-tool MCP JSON-RPC 2.0 server (`fi-mcp`).

Shares 100% of tool schemas, input validation, redaction, investigation orchestration,
and AF_UNIX GET-only daemon communication with `ConversationalToolService` and
`InvestigationService` — zero duplicate logic, stdlib-only (Python 3.14 `-I` & 3.15).
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from fedora_intelligence.conversational.client import ReadOnlyDaemonClient
from fedora_intelligence.conversational.m1e3 import (
    TOOL_INVESTIGATE,
    InvestigationService,
    build_m1e3_mcp_tool_definition,
)
from fedora_intelligence.conversational.redaction import sanitize_error_text
from fedora_intelligence.conversational.schemas import ALL_TOOL_NAMES, TOOL_SCHEMAS
from fedora_intelligence.conversational.tools import ConversationalToolService

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "fi-mcp"
SERVER_VERSION = "0.1.0"

CANONICAL_MCP_TOOL_NAMES: tuple[str, ...] = (*ALL_TOOL_NAMES, TOOL_INVESTIGATE)


class FedoraIntelligenceMcpServer:
    """Canonical 7-tool read-only MCP JSON-RPC 2.0 dispatcher over shared canonical services."""

    def __init__(
        self,
        service: ConversationalToolService | None = None,
        *,
        investigation_service: InvestigationService | None = None,
        client: ReadOnlyDaemonClient | None = None,
    ) -> None:
        if service is not None:
            resolved_service = service
        elif investigation_service is not None:
            resolved_service = investigation_service.conversational_service
        else:
            resolved_client = client if client is not None else ReadOnlyDaemonClient()
            resolved_service = ConversationalToolService(resolved_client)

        self._service = resolved_service
        self._investigation_service = (
            investigation_service
            if investigation_service is not None
            else InvestigationService(service=self._service)
        )

    @property
    def conversational_service(self) -> ConversationalToolService:
        return self._service

    @property
    def investigation_service(self) -> InvestigationService:
        return self._investigation_service

    def list_tools(self) -> list[dict[str, Any]]:
        """Return exact 7 read-only MCP tool definitions (6 M1-E1 + 1 M1-E3 `fi_investigate`)."""
        tools: list[dict[str, Any]] = []
        seen: set[str] = set()
        for name in ALL_TOOL_NAMES:
            schema = TOOL_SCHEMAS[name]
            seen.add(name)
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
        inv_def = build_m1e3_mcp_tool_definition()
        inv_name = str(inv_def.get("name"))
        if inv_name not in seen:
            tools.append(inv_def)
        return tools

    def _dispatch_tool(self, tool_name: str, arguments: Any) -> dict[str, Any]:
        """Dispatch one MCP tool call through canonical services without leaking tracebacks."""
        try:
            if tool_name == TOOL_INVESTIGATE:
                return self._investigation_service.investigate(arguments)
            return self._service.execute(tool_name, arguments)
        except Exception as exc:  # pragma: no cover - defensive last-resort boundary
            return {
                "ok": False,
                "mode": "read_only",
                "tool": tool_name,
                "error": {
                    "code": "upstream_error",
                    "message": sanitize_error_text(str(exc)) or "Tool execution failed.",
                },
            }

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request object and return a JSON-RPC 2.0 response."""
        req_id = request.get("id")
        method = request.get("method")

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
            raw_params = request.get("params")
            if not isinstance(raw_params, dict):
                return self._jsonrpc_error(req_id, -32602, "Invalid 'params' object for tools/call.")
            tool_name = raw_params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return self._jsonrpc_error(req_id, -32602, "Missing or invalid tool 'name'.")
            arguments = raw_params.get("arguments", {})
            result = self._dispatch_tool(tool_name, arguments)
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

    def run_stdio(
        self,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 over stdin/stdout until EOF."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for line in in_stream:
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
                out_stream.write(json.dumps(resp, separators=(",", ":")) + "\n")
                out_stream.flush()


def create_mcp_server(
    *,
    service: ConversationalToolService | None = None,
    investigation_service: InvestigationService | None = None,
    client: ReadOnlyDaemonClient | None = None,
) -> FedoraIntelligenceMcpServer:
    """Create the canonical 7-tool read-only MCP server instance."""
    return FedoraIntelligenceMcpServer(
        service=service,
        investigation_service=investigation_service,
        client=client,
    )


def main() -> int:
    from fedora_intelligence.mcp.cli import main as cli_main

    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
