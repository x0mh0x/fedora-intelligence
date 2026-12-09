"""Fedora Intelligence — Hermes Agent Unified Plugin entry point.

Milestone M1-A: minimal strictly read-only registration proof.
Canonical Fedora diagnostic tools are wired in M1-D over fi-daemon's AF_UNIX socket.
"""

from __future__ import annotations

from typing import Any


def register(ctx: Any) -> None:
    """Register Fedora Intelligence plugin hooks with Hermes Agent.

    In M1-A this is intentionally a read-only no-op while proving Unified Plugin
    discovery, Desktop UI mounting, authenticated REST, and live push events.
    """
    _ = ctx
