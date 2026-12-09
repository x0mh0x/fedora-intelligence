"""Fedora Intelligence — Hermes Agent Unified Plugin entry point.

Registers the seven canonical read-only conversational and contextual
investigation tools with Hermes Agent from the self-contained stdlib bundle
under `hermes-plugin/_bundled_src/`, compatible with Hermes Plugin Catalog
sparse-checkout installs (`subdir: hermes-plugin`) and isolated Python 3.14 (`-I`).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


def _resolve_bundled_src() -> Path | None:
    """Resolve the self-contained stdlib runtime packaged inside `hermes-plugin/`.

    Works identically in Hermes catalog sparse-checkout installations,
    `hermes plugins doctor` temporary staging copies, and repository checkouts
    with zero dependency on sibling `../src/`, CWD, HOME, `.venv`, or `PYTHONPATH`.
    """
    bundled = Path(__file__).resolve().parent / "_bundled_src"
    if (bundled / "fedora_intelligence").is_dir():
        return bundled
    return None


def _ensure_bundled_src_on_path() -> None:
    """Append the self-contained `_bundled_src/` tree to `sys.path` without shadowing core modules."""
    bundled_src = _resolve_bundled_src()
    if bundled_src is None:
        return
    src_str = str(bundled_src)
    if src_str not in sys.path:
        sys.path.append(src_str)


def register(ctx: Any) -> None:
    """Register Fedora Intelligence read-only conversational tools with Hermes Agent."""
    _ensure_bundled_src_on_path()
    from fedora_intelligence.conversational.hermes_adapter import register_hermes_tools
    from fedora_intelligence.conversational.m1e3.adapter import register_m1e3_hermes_tool

    register_hermes_tools(ctx)
    register_m1e3_hermes_tool(ctx)
