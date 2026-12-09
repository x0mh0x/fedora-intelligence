"""Dedicated standalone stdio CLI entry point for `fi-mcp`.

Keeps stdout strictly reserved for newline-delimited MCP JSON-RPC 2.0 frames;
all diagnostics and error messages are directed exclusively to stderr.
Stdlib-only so it runs cleanly under both `.venv` (Python 3.15) and isolated Python 3.14 (`-I`).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from fedora_intelligence.conversational.client import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_TIMEOUT_SECONDS,
    ReadOnlyDaemonClient,
)
from fedora_intelligence.conversational.redaction import sanitize_error_text
from fedora_intelligence.mcp.server import create_mcp_server


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fi-mcp",
        description="Run the canonical read-only Fedora Intelligence MCP stdio server (7 tools).",
        add_help=True,
    )
    parser.add_argument(
        "--socket-path",
        type=Path,
        default=None,
        help="Optional override path for fi-daemon AF_UNIX socket (read-only).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Bounded daemon socket timeout in seconds (0.2-{MAX_TIMEOUT_SECONDS:.1f}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the canonical 7-tool read-only `fi-mcp` stdio server."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else 2

    if args.timeout < 0.2 or args.timeout > MAX_TIMEOUT_SECONDS:
        sys.stderr.write(
            f"fi-mcp: --timeout must be between 0.2 and {MAX_TIMEOUT_SECONDS:.1f} seconds.\n"
        )
        return 2

    try:
        client = ReadOnlyDaemonClient(
            socket_path=args.socket_path,
            timeout_seconds=args.timeout,
        )
        server = create_mcp_server(client=client)
        server.run_stdio()
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    except Exception as exc:
        msg = sanitize_error_text(str(exc)) or "Fatal fi-mcp startup or runtime error."
        sys.stderr.write(f"fi-mcp: {msg}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
