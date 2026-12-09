"""Fedora Intelligence — Hermes Agent Unified Plugin entry point.

Registers the canonical M1-E1 read-only conversational intelligence tools with
Hermes Agent using repository-relative import resolution compatible with
Hermes's isolated Python 3.14 runtime (`-I`).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


def _resolve_repo_src() -> Path | None:
    """Resolve the repository `src/` tree deterministically without CWD or env dependencies.

    1. Primary: repository-relative from this resolved module (`hermes-plugin/__init__.py` -> `../src`).
    2. Fallback: resolve the installed Hermes user plugin symlink (`~/.hermes/plugins/fedora-intelligence`)
       when tooling such as `hermes plugins doctor` executes a staged temporary copy of `hermes-plugin/`.
    """
    primary = Path(__file__).resolve().parent.parent / "src"
    if primary.is_dir():
        return primary
    installed = Path.home() / ".hermes" / "plugins" / "fedora-intelligence"
    try:
        fallback = installed.resolve(strict=True).parent / "src"
    except OSError:
        return None
    return fallback if fallback.is_dir() else None


def _ensure_repo_src_on_path() -> None:
    """Append the repository `src/` tree to `sys.path` if present without shadowing core modules."""
    repo_src = _resolve_repo_src()
    if repo_src is None:
        return
    src_str = str(repo_src)
    if src_str not in sys.path:
        sys.path.append(src_str)


def register(ctx: Any) -> None:
    """Register Fedora Intelligence read-only conversational tools with Hermes Agent."""
    _ensure_repo_src_on_path()
    from fedora_intelligence.conversational.hermes_adapter import register_hermes_tools
    from fedora_intelligence.conversational.m1e3.adapter import register_m1e3_hermes_tool

    register_hermes_tools(ctx)
    register_m1e3_hermes_tool(ctx)
