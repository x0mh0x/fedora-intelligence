"""Isolated M1-A contract, read-only enforcement, and Hermes lint verification tests."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_ROOT = REPO_ROOT / "hermes-plugin"
PLUGIN_API_PATH = PLUGIN_ROOT / "dashboard" / "plugin_api.py"
PLUGIN_MANIFEST_PATH = PLUGIN_ROOT / "dashboard" / "manifest.json"
PLUGIN_YAML_PATH = PLUGIN_ROOT / "plugin.yaml"
DESKTOP_PLUGIN_PATH = PLUGIN_ROOT / "desktop" / "plugin.js"
HERMES_AGENT_ROOT = Path("/home/husain/.hermes/hermes-agent")

ALLOWED_DESKTOP_IMPORTS = frozenset({
    "@hermes/plugin-sdk",
    "react",
    "react/jsx-runtime",
})


def _load_plugin_api_module():
    spec = importlib.util.spec_from_file_location("fi_m1a_plugin_api", PLUGIN_API_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestM1APluginContract(unittest.TestCase):
    def test_manifest_ids_match(self) -> None:
        dash_manifest = json.loads(PLUGIN_MANIFEST_PATH.read_text(encoding="utf-8"))
        yaml_text = PLUGIN_YAML_PATH.read_text(encoding="utf-8")
        js_text = DESKTOP_PLUGIN_PATH.read_text(encoding="utf-8")

        self.assertEqual(dash_manifest["name"], "fedora-intelligence")
        self.assertEqual(dash_manifest["api"], "plugin_api.py")
        self.assertRegex(yaml_text, r"(?m)^name:\s*fedora-intelligence\s*$")
        self.assertIn("const PLUGIN_ID = 'fedora-intelligence'", js_text)

    def test_desktop_plugin_imports_strictly_allowlisted(self) -> None:
        source = DESKTOP_PLUGIN_PATH.read_text(encoding="utf-8")
        specifiers = re.findall(r"""from\s+['"]([^'"]+)['"]""", source)
        self.assertTrue(specifiers, "Expected at least one ESM import")
        for spec in specifiers:
            self.assertIn(
                spec,
                ALLOWED_DESKTOP_IMPORTS,
                f"Disallowed desktop plugin import specifier: {spec}",
            )

    def test_hermes_static_desktop_admission_lint(self) -> None:
        if not HERMES_AGENT_ROOT.is_dir():
            self.skipTest("Hermes agent checkout not present on host")
        if str(HERMES_AGENT_ROOT) not in sys.path:
            sys.path.insert(0, str(HERMES_AGENT_ROOT))
        from hermes_cli.plugin_validate_desktop import (
            desktop_review_findings,
            desktop_surface_findings,
        )

        source = DESKTOP_PLUGIN_PATH.read_text(encoding="utf-8")
        self.assertEqual(desktop_surface_findings(source), [])
        self.assertEqual(desktop_review_findings(source), [])

    def test_plugin_api_structurally_readonly(self) -> None:
        module = _load_plugin_api_module()
        router = module.router
        http_routes = []
        ws_routes = []
        for route in router.routes:
            methods = getattr(route, "methods", None)
            if methods is not None:
                http_routes.append((route.path, set(methods)))
                # Strictly read-only: only GET / HEAD allowed, zero POST/PUT/PATCH/DELETE.
                disallowed = set(methods) - {"GET", "HEAD"}
                self.assertEqual(
                    disallowed,
                    set(),
                    f"Mutating HTTP methods found on {route.path}: {disallowed}",
                )
            else:
                ws_routes.append(route.path)

        self.assertIn(("/ping", {"GET"}), http_routes)
        self.assertIn("/events", ws_routes)

    def test_plugin_api_ping_and_live_websocket_probe(self) -> None:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        module = _load_plugin_api_module()
        app = FastAPI()
        app.include_router(module.router, prefix="/api/plugins/fedora-intelligence")

        broadcasts: list[tuple[str, str, dict]] = []

        def fake_broadcast(plugin_id: str, event: str, payload: dict) -> None:
            broadcasts.append((plugin_id, event, payload))

        with TestClient(app) as client:
            resp = client.get("/api/plugins/fedora-intelligence/ping")
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertTrue(body["ok"])
            self.assertEqual(body["plugin"], "fedora-intelligence")
            self.assertEqual(body["mode"], "read_only")
            self.assertEqual(body["stage"], "M1-A")

            # Verify non-GET verbs are rejected (405 Method Not Allowed)
            post_resp = client.post("/api/plugins/fedora-intelligence/ping")
            self.assertEqual(post_resp.status_code, 405)

            # Verify read-only WebSocket pushes immediate tick and emits plugin event
            with patch.object(module, "_emit_probe_broadcast", side_effect=lambda p: fake_broadcast("fedora-intelligence", "probe.tick", p)):
                with client.websocket_connect("/api/plugins/fedora-intelligence/events") as ws:
                    frame = ws.receive_json()
                    self.assertEqual(frame["type"], "probe.tick")
                    self.assertEqual(frame["plugin"], "fedora-intelligence")
                    self.assertEqual(frame["mode"], "read_only")
                    self.assertEqual(frame["seq"], 1)

            self.assertEqual(len(broadcasts), 1)
            self.assertEqual(broadcasts[0][0], "fedora-intelligence")
            self.assertEqual(broadcasts[0][1], "probe.tick")
            self.assertEqual(broadcasts[0][2]["seq"], 1)

    def test_hermes_event_name_grammar_valid(self) -> None:
        if not HERMES_AGENT_ROOT.is_dir():
            self.skipTest("Hermes agent checkout not present on host")
        if str(HERMES_AGENT_ROOT) not in sys.path:
            sys.path.insert(0, str(HERMES_AGENT_ROOT))
        from hermes_cli.plugin_events import plugin_event_name

        self.assertEqual(
            plugin_event_name("fedora-intelligence", "probe.tick"),
            "plugin.fedora-intelligence.probe.tick",
        )


if __name__ == "__main__":
    unittest.main()
