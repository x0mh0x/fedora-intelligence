"""Isolated M1-E5.1 7-tool read-only MCP JSON-RPC 2.0 server (`fi-mcp` candidate).

Composes the canonical M1-E1 6-tool `FedoraIntelligenceMcpServer` with the canonical
M1-E3 `fi_investigate` capability (`InvestigationService` + `build_m1e3_mcp_tool_definition`)
over a single shared `ConversationalToolService` and `ReadOnlyDaemonClient`.

Strictly isolated during M1-E5.1: default `FedoraIntelligenceMcpServer` remains 6 tools
and no external MCP client configuration is modified until M1-E5.2.
Stdlib-only: compatible with both `.venv` (Python 3.15) and Hermes isolated Python 3.14 (`-I`).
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
from fedora_intelligence.conversational.schemas import ALL_TOOL_NAMES
from fedora_intelligence.conversational.tools import ConversationalToolService
from fedora_intelligence.mcp.server import FedoraIntelligenceMcpServer

M1E5_MCP_TOOL_NAMES: tuple[str, ...] = (*ALL_TOOL_NAMES, TOOL_INVESTIGATE)


class InvestigationMcpServer(FedoraIntelligenceMcpServer):
    """Isolated 7-tool read-only MCP server composing M1-E1 tools and M1-E3 `fi_investigate`."""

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

        super().__init__(service=resolved_service)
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
        tools = super().list_tools()
        existing_names = {str(t.get("name")) for t in tools}
        inv_def = build_m1e3_mcp_tool_definition()
        if str(inv_def.get("name")) not in existing_names:
            tools.append(inv_def)
        return tools

    def _dispatch_tool(self, tool_name: str, arguments: Any) -> dict[str, Any]:
        """Dispatch one MCP tool call through the canonical service without leaking tracebacks."""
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
        """Process one JSON-RPC 2.0 request against the isolated 7-tool read-only MCP surface."""
        req_id = request.get("id")
        method = request.get("method")
        if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
            return self._jsonrpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request.")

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

        return super().handle_jsonrpc(request)

    def run_stdio(
        self,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Serve newline-delimited JSON-RPC 2.0 over stdin/stdout (supports injected test streams)."""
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


def create_m1e5_mcp_server(
    *,
    service: ConversationalToolService | None = None,
    investigation_service: InvestigationService | None = None,
    client: ReadOnlyDaemonClient | None = None,
) -> InvestigationMcpServer:
    """Create an isolated 7-tool read-only M1-E5.1 MCP server instance."""
    return InvestigationMcpServer(
        service=service,
        investigation_service=investigation_service,
        client=client,
    )


def main() -> None:
    create_m1e5_mcp_server().run_stdio()


if __name__ == "__main__":
    main()
