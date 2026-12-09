"""Hermes runtime (Python 3.14.9) tests for M1-C3 thin GET-only proxy routes in plugin_api.py."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

REPO_ROOT = Path(__file__).resolve().parents[2]
PLUGIN_API_PATH = REPO_ROOT / "hermes-plugin" / "dashboard" / "plugin_api.py"


def _load_plugin_api():
    spec = importlib.util.spec_from_file_location("fi_m1c3_plugin_api", PLUGIN_API_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestM1C3HermesProxyRoutes(unittest.TestCase):
    def test_m1c3_proxy_routes_validation_and_get_only(self) -> None:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        mod = _load_plugin_api()
        app = FastAPI()
        app.include_router(mod.router, prefix="/api/plugins/fedora-intelligence")

        captured_paths: list[str] = []

        async def _fake_fetch(path: str):
            captured_paths.append(path)
            return 200, {"ok": True, "proxied_path": path}

        with (
            patch.object(mod, "_fetch_daemon_json", new=AsyncMock(side_effect=_fake_fetch)),
            TestClient(app) as client,
        ):
            # Valid GET proxy routes
            for url in (
                "/api/plugins/fedora-intelligence/daemon/health/system",
                "/api/plugins/fedora-intelligence/daemon/health/domains/hardware",
                "/api/plugins/fedora-intelligence/daemon/observations?domain=power&limit=25",
                "/api/plugins/fedora-intelligence/daemon/observations/obs_1234abcd",
                "/api/plugins/fedora-intelligence/daemon/incidents?domain=storage&severity=warning",
                "/api/plugins/fedora-intelligence/daemon/incidents/history?status=resolved&limit=10",
                "/api/plugins/fedora-intelligence/daemon/incidents/inc_deadbeef",
                "/api/plugins/fedora-intelligence/daemon/capabilities/freshness",
            ):
                resp = client.get(url)
                self.assertEqual(resp.status_code, 200, f"Failed GET {url}: {resp.text}")
                self.assertTrue(resp.json()["ok"])

            # Strict input validation blocks bad domains, IDs, severities, statuses before proxying
            prev_count = len(captured_paths)
            self.assertEqual(
                client.get("/api/plugins/fedora-intelligence/daemon/health/domains/evil").status_code, 400
            )
            self.assertEqual(
                client.get("/api/plugins/fedora-intelligence/daemon/observations/bad$id!").status_code, 400
            )
            self.assertEqual(
                client.get("/api/plugins/fedora-intelligence/daemon/incidents/bad$id!").status_code, 400
            )
            self.assertEqual(
                client.get("/api/plugins/fedora-intelligence/daemon/incidents?severity=bogus").status_code,
                400,
            )
            self.assertEqual(
                client.get(
                    "/api/plugins/fedora-intelligence/daemon/incidents/history?status=bogus"
                ).status_code,
                400,
            )
            self.assertEqual(len(captured_paths), prev_count)

            # Non-GET verbs structurally rejected with 405
            for url in (
                "/api/plugins/fedora-intelligence/daemon/health/system",
                "/api/plugins/fedora-intelligence/daemon/incidents",
                "/api/plugins/fedora-intelligence/daemon/observations",
            ):
                self.assertEqual(client.post(url).status_code, 405)
                self.assertEqual(client.delete(url).status_code, 405)


if __name__ == "__main__":
    unittest.main()
