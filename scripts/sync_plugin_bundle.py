#!/usr/bin/env python3
"""Sync or verify the self-contained stdlib conversational bundle inside `hermes-plugin/`.

Canonical source of truth: `src/fedora_intelligence/` (exact 11 stdlib-only modules).
Distribution target: `hermes-plugin/_bundled_src/fedora_intelligence/` (required for
Hermes Plugin Catalog sparse-checkout installs using `subdir: hermes-plugin`).

Usage:
    python3 scripts/sync_plugin_bundle.py          # copy canonical modules into hermes-plugin/
    python3 scripts/sync_plugin_bundle.py --check  # exit 0 iff byte-for-byte identical, else 1
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = REPO_ROOT / "src"
BUNDLE_ROOT = REPO_ROOT / "hermes-plugin" / "_bundled_src"

CANONICAL_RELATIVE_FILES: tuple[str, ...] = (
    "fedora_intelligence/__init__.py",
    "fedora_intelligence/conversational/__init__.py",
    "fedora_intelligence/conversational/client.py",
    "fedora_intelligence/conversational/hermes_adapter.py",
    "fedora_intelligence/conversational/redaction.py",
    "fedora_intelligence/conversational/schemas.py",
    "fedora_intelligence/conversational/tools.py",
    "fedora_intelligence/conversational/m1e3/__init__.py",
    "fedora_intelligence/conversational/m1e3/adapter.py",
    "fedora_intelligence/conversational/m1e3/schemas.py",
    "fedora_intelligence/conversational/m1e3/service.py",
)


def list_bundled_python_files() -> list[str]:
    """Return sorted POSIX relative paths of all non-cache files under `BUNDLE_ROOT`."""
    if not BUNDLE_ROOT.is_dir():
        return []
    found: list[str] = []
    for path in sorted(BUNDLE_ROOT.rglob("*")):
        if path.is_dir():
            continue
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        found.append(path.relative_to(BUNDLE_ROOT).as_posix())
    return found


def check_parity() -> list[str]:
    """Return a list of parity drift messages; empty list means 100% byte-for-byte parity."""
    errors: list[str] = []
    expected_set = set(CANONICAL_RELATIVE_FILES)
    actual_files = list_bundled_python_files()
    actual_set = set(actual_files)

    for extra in sorted(actual_set - expected_set):
        errors.append(f"Unexpected extra file in plugin bundle: {extra}")

    for rel in CANONICAL_RELATIVE_FILES:
        src_path = SRC_ROOT / rel
        dst_path = BUNDLE_ROOT / rel
        if not src_path.is_file():
            errors.append(f"Missing canonical source file: src/{rel}")
            continue
        if not dst_path.is_file():
            errors.append(f"Missing bundled plugin file: hermes-plugin/_bundled_src/{rel}")
            continue
        if src_path.read_bytes() != dst_path.read_bytes():
            errors.append(f"Content drift detected: src/{rel} != hermes-plugin/_bundled_src/{rel}")

    return errors


def sync_bundle() -> list[str]:
    """Sync the exact 11 canonical stdlib files into `hermes-plugin/_bundled_src/`."""
    if BUNDLE_ROOT.exists():
        shutil.rmtree(BUNDLE_ROOT)
    copied: list[str] = []
    for rel in CANONICAL_RELATIVE_FILES:
        src_path = SRC_ROOT / rel
        if not src_path.is_file():
            raise FileNotFoundError(f"Canonical source file not found: {src_path}")
        dst_path = BUNDLE_ROOT / rel
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_path, dst_path)
        copied.append(rel)
    return copied


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync or verify hermes-plugin bundled stdlib sources.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify byte-for-byte parity without modifying files.",
    )
    args = parser.parse_args(argv)

    if args.check:
        errors = check_parity()
        if errors:
            for err in errors:
                sys.stderr.write(f"PARITY ERROR: {err}\n")
            return 1
        print(f"PARITY OK: {len(CANONICAL_RELATIVE_FILES)} bundled files match canonical src/ byte-for-byte.")
        return 0

    copied = sync_bundle()
    errors = check_parity()
    if errors:
        for err in errors:
            sys.stderr.write(f"PARITY ERROR: {err}\n")
        return 1
    print(f"SYNC OK: {len(copied)} canonical stdlib files synced to hermes-plugin/_bundled_src/.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
