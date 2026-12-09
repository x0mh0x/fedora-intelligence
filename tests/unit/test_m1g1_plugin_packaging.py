"""M1-G1 tests for self-contained `hermes-plugin/` sparse-checkout packaging and parity.

Verifies:
- Byte-for-byte parity between canonical `src/fedora_intelligence/` and `hermes-plugin/_bundled_src/`.
- Clean `subdir`-only installation (only `hermes-plugin/` present, no sibling `src/`,
  empty `HOME`/`HERMES_HOME`, `PYTHONPATH`/`VIRTUAL_ENV` unset, Python `-I`, `cwd=/tmp`).
- Exact 7-tool registration (`override=False`, `toolset="fedora_intelligence"`).
- Graceful `daemon_offline` responses with zero traceback leakage when `fi-daemon` is absent.
- Static AST security audit confirming stdlib-only read-only code in bundled plugin files.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = REPO_ROOT / "hermes-plugin"
BUNDLED_ROOT = PLUGIN_DIR / "_bundled_src"
SYNC_SCRIPT = REPO_ROOT / "scripts" / "sync_plugin_bundle.py"

EXPECTED_SEVEN_TOOLS = [
    "fi_get_system_overview",
    "fi_get_domain_health",
    "fi_get_active_incidents",
    "fi_get_incident_detail",
    "fi_get_observations",
    "fi_get_collector_status",
    "fi_investigate",
]


def _load_sync_module():
    spec = importlib.util.spec_from_file_location("fi_sync_plugin_bundle", SYNC_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestM1G1PluginPackaging(unittest.TestCase):
    def test_bundled_sources_match_canonical_src_byte_for_byte(self) -> None:
        sync_mod = _load_sync_module()
        errors = sync_mod.check_parity()
        self.assertEqual(errors, [], f"Bundled plugin parity drift detected: {errors}")

        # Verify CLI --check mode exits 0 cleanly
        proc = subprocess.run(
            [sys.executable, str(SYNC_SCRIPT), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PARITY OK", proc.stdout)

        # Ensure bundled tree contains only the exact 11 stdlib conversational files
        bundled_files = sync_mod.list_bundled_python_files()
        self.assertEqual(len(bundled_files), 11)
        for rel in bundled_files:
            self.assertNotIn("daemon/", rel)
            self.assertNotIn("mcp/", rel)

    def test_entrypoint_has_no_sibling_src_or_home_fallback(self) -> None:
        init_src = (PLUGIN_DIR / "__init__.py").read_text(encoding="utf-8")
        self.assertIn("_bundled_src", init_src)
        self.assertNotIn("parent.parent", init_src)
        self.assertNotIn("Path.home()", init_src)

    def test_isolated_subdir_only_load_seven_tools_and_missing_daemon_graceful(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fi-m1g1-subdir-") as tmp:
            tmp_path = Path(tmp)
            clean_home = tmp_path / "home"
            clean_hermes = tmp_path / "hermes"
            clean_home.mkdir()
            clean_hermes.mkdir()

            # Simulate Hermes catalog sparse-checkout: copy ONLY hermes-plugin/ (no sibling src/)
            installed = clean_hermes / "plugins" / "fedora-intelligence"
            installed.parent.mkdir(parents=True)
            shutil.copytree(
                PLUGIN_DIR,
                installed,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "node_modules", "dist"),
            )
            self.assertFalse((installed.parent / "src").exists())
            self.assertFalse((clean_hermes / "src").exists())

            missing_sock = tmp_path / "no-daemon.sock"
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(clean_home),
                "HERMES_HOME": str(clean_hermes),
                "FI_SOCKET_PATH": str(missing_sock),
                "XDG_RUNTIME_DIR": str(tmp_path),
            }

            probe_code = f"""
import importlib.util, json, sys
from pathlib import Path

plugin_init = Path({str(installed / '__init__.py')!r})
spec = importlib.util.spec_from_file_location('fi_isolated_plugin', plugin_init)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

registered = []
class FakeCtx:
    def register_tool(self, **kwargs):
        registered.append(kwargs)

mod.register(FakeCtx())

names = [r['name'] for r in registered]
assert names == {EXPECTED_SEVEN_TOOLS!r}, names
assert len(set(names)) == 7
for r in registered:
    assert r['toolset'] == 'fedora_intelligence'
    assert r['override'] is False
    assert r['is_async'] is False
    assert r['schema']['parameters']['additionalProperties'] is False

# Ensure imported fedora_intelligence came strictly from the isolated _bundled_src/
import fedora_intelligence
resolved_pkg = str(Path(fedora_intelligence.__file__).resolve())
assert resolved_pkg.startswith({str(installed / '_bundled_src')!r}), resolved_pkg

# Invoke representative tools with missing daemon: must return structured daemon_offline
by_name = {{r['name']: r['handler'] for r in registered}}
checks = [
    ('fi_get_system_overview', {{}}),
    ('fi_get_domain_health', {{'domain': 'security'}}),
    ('fi_get_active_incidents', {{'limit': 5}}),
    ('fi_get_collector_status', {{}}),
    ('fi_investigate', {{'target': 'system'}}),
    ('fi_investigate', {{'target': 'domain', 'domain': 'hardware'}}),
    ('fi_investigate', {{'target': 'incident', 'incident_id': 'inc_missing'}}),
]
results = []
for tool_name, args in checks:
    raw = by_name[tool_name](args)
    assert 'Traceback' not in raw, raw
    parsed = json.loads(raw)
    assert parsed['ok'] is False, parsed
    assert parsed['error']['code'] == 'daemon_offline', parsed
    results.append((tool_name, parsed['error']['code']))

print('ISOLATED_SUBDIR_OK', json.dumps({{'tools': names, 'offline_checks': results}}))
"""
            # Use base interpreter (outside .venv) so editable .pth cannot leak repo src/
            base_python = Path(sys.base_prefix) / "bin" / "python3"
            isolated_python = str(base_python) if base_python.is_file() else sys.executable

            proc = subprocess.run(
                [isolated_python, "-I", "-c", probe_code],
                cwd="/tmp",
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Isolated subdir test failed:\nstdout={proc.stdout}\nstderr={proc.stderr}",
            )
            self.assertIn("ISOLATED_SUBDIR_OK", proc.stdout)

    def test_static_ast_security_audit_bundled_plugin_stdlib_only_readonly(self) -> None:
        forbidden_imports = {
            "subprocess",
            "sqlite3",
            "dbus_next",
            "systemd",
            "httpx",
            "requests",
            "urllib.request",
            "pydantic",
            "fastapi",
            "shutil",
            "ctypes",
        }
        forbidden_name_calls = {"eval", "exec", "compile"}
        forbidden_attr_calls = {"system", "popen", "Popen"}

        py_files = [PLUGIN_DIR / "__init__.py", *sorted(BUNDLED_ROOT.rglob("*.py"))]
        self.assertEqual(len(py_files), 12)

        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        mod_name = alias.name
                        self.assertNotIn(mod_name, forbidden_imports, str(py_file))
                        self.assertNotIn(mod_name.split(".")[0], forbidden_imports, str(py_file))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mod_name = node.module
                    self.assertNotIn(mod_name, forbidden_imports, str(py_file))
                    self.assertNotIn(mod_name.split(".")[0], forbidden_imports, str(py_file))
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        self.assertNotIn(node.func.id, forbidden_name_calls, str(py_file))
                    elif isinstance(node.func, ast.Attribute):
                        self.assertNotIn(node.func.attr, forbidden_attr_calls, str(py_file))
            for verb in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"'):
                self.assertNotIn(verb, source, str(py_file))


if __name__ == "__main__":
    unittest.main()
