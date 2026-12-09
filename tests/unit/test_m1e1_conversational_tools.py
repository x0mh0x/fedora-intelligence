"""Comprehensive M1-E1 unit, security, data-integrity, failure, and adapter tests.

Runs in both `.venv` (Python 3.15) and Hermes Agent's isolated runtime (Python 3.14)
using only stdlib + `fedora_intelligence.conversational` / `fedora_intelligence.mcp`.
"""

from __future__ import annotations

import ast
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from fedora_intelligence.conversational import (
    ALL_TOOL_NAMES,
    ALLOWED_DOMAINS,
    TOOL_ACTIVE_INCIDENTS,
    TOOL_COLLECTOR_STATUS,
    TOOL_DOMAIN_HEALTH,
    TOOL_INCIDENT_DETAIL,
    TOOL_OBSERVATIONS,
    TOOL_SCHEMAS,
    TOOL_SYSTEM_OVERVIEW,
    TOOLSET_NAME,
    ConversationalToolService,
    DaemonClientError,
    ReadOnlyDaemonClient,
    is_allowed_daemon_path,
    redact_value,
    register_hermes_tools,
    sanitize_error_text,
)
from fedora_intelligence.mcp import FedoraIntelligenceMcpServer

REPO_ROOT = Path(__file__).resolve().parents[2]


class _FakeDaemonClient(ReadOnlyDaemonClient):
    """Deterministic in-memory stand-in for `ReadOnlyDaemonClient` enforcing the same allowlist."""

    def __init__(self, routes: dict[str, Any]) -> None:
        super().__init__(socket_path=Path("/nonexistent/test.sock"))
        self._routes = routes
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def get_json(self, path: str, query: dict[str, Any] | None = None) -> dict[str, Any]:
        target = path
        if query:
            from urllib.parse import urlencode

            target = f"{path}?{urlencode(query)}"
        if not is_allowed_daemon_path(target):
            raise DaemonClientError("invalid_arguments", "Disallowed route", 400)
        self.calls.append((path, query))
        outcome = self._routes.get(path)
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is None:
            raise DaemonClientError("not_found", f"Resource not found: {path}", 404)
        return outcome


def _sample_fixtures() -> dict[str, Any]:
    domains: dict[str, Any] = {}
    for d in sorted(ALLOWED_DOMAINS):
        domains[d] = {
            "domain": d,
            "severity": "attention" if d == "power" else "healthy",
            "evaluated_at": "2026-12-09T19:00:00Z",
            "confidence": "high",
            "stale": d == "hardware",
            "data_quality_notes": (
                ["Audit/AVC visibility is permission_limited"] if d == "security" else []
            ),
            "findings": (
                [
                    {
                        "rule_id": "power.battery.wear_moderate",
                        "domain": "power",
                        "severity": "attention",
                        "is_incident_candidate": False,
                        "title": "Moderate battery wear (60.2% design capacity)",
                        "explanation": "Retained capacity is 60.21% after 449 cycles.",
                        "fingerprint": "fp_power_wear",
                        "correlation_key": "battery:BAT0",
                        "observation_ids": ["obs_bat_health"],
                        "confidence": "high",
                        "provenance": "UPower",
                        "evidence": {"health_percent": 60.21, "api_token": "leak_me_not"},
                    }
                ]
                if d == "power"
                else []
            ),
            "observation_count": 4,
            "summary": f"{d} health summary",
        }

    routes: dict[str, Any] = {
        "/v1/health/system": {
            "api_version": "v1",
            "mode": "read_only",
            "evaluated_at": "2026-12-09T19:00:00Z",
            "overall_severity": "attention",
            "confidence": "high",
            "psi_thresholds_enabled": False,
            "active_incident_count": 1,
            "summary": "System health is attention (power=attention)",
            "domains": domains,
        },
        "/v1/overview": {
            "api_version": "v1",
            "mode": "read_only",
            "generated_at": "2026-12-09T19:00:00Z",
            "host_metrics": {
                "hostname": "ThinkPad",
                "os_pretty_name": "Fedora Linux 45 (Workstation Edition)",
                "kernel_release": "7.3.8-300.fc45.x86_64",
                "uptime_seconds": 7200.0,
                "cpu_usage_percent": 5.4,
                "mem_used_percent": 38.2,
                "mem_total_bytes": 16 * 1024**3,
                "mem_available_bytes": 10 * 1024**3,
            },
            "journal_probe": {
                "journal_scope": "user_only",
                "system_journal_policy_disabled": True,
                "user_journal_readable": True,
                "data_threshold_bytes": 256,
                "cached": True,
            },
        },
        "/v1/capabilities/freshness": {
            "api_version": "v1",
            "mode": "read_only",
            "generated_at": "2026-12-09T19:00:00Z",
            "collectors": [
                {
                    "collector": "hardware",
                    "capability": {
                        "collector": "hardware",
                        "status": "available",
                        "reason": None,
                        "missing_permissions": [],
                        "available_features": ["cpu_scaling", "cpu_package_temp"],
                        "unavailable_features": ["discrete_gpu:not_detected"],
                        "last_checked_at": "2026-12-09T19:00:00Z",
                    },
                    "freshness": {
                        "collected_at": "2026-12-09T18:57:00Z",
                        "last_success_at": "2026-12-09T18:57:00Z",
                        "age_seconds": 180.0,
                        "stale": True,
                        "stale_after_seconds": 45.0,
                        "interval_seconds": 15.0,
                        "consecutive_failures": 1,
                        "last_duration_ms": 14.2,
                        "last_error": (
                            "Traceback (most recent call last):\n"
                            '  File "/home/husain/secret.py", line 10\n'
                            "OSError: hwmon timeout on /home/husain/test token=abc123"
                        ),
                    },
                },
                {
                    "collector": "security",
                    "capability": {
                        "collector": "security",
                        "status": "degraded",
                        "reason": "Audit/AVC requires CAP_AUDIT_READ",
                        "missing_permissions": ["CAP_AUDIT_READ"],
                        "available_features": ["selinux_status"],
                        "unavailable_features": ["audit_avc_visibility:permission_limited"],
                        "last_checked_at": "2026-12-09T19:00:00Z",
                    },
                    "freshness": {
                        "collected_at": "2026-12-09T18:59:50Z",
                        "last_success_at": "2026-12-09T18:59:50Z",
                        "age_seconds": 10.0,
                        "stale": False,
                        "stale_after_seconds": 180.0,
                        "interval_seconds": 60.0,
                        "consecutive_failures": 0,
                        "last_duration_ms": 9.8,
                        "last_error": None,
                    },
                },
                {
                    "collector": "storage",
                    "capability": {
                        "collector": "storage",
                        "status": "unavailable",
                        "reason": "UDisks2 unavailable",
                        "missing_permissions": [],
                        "available_features": [],
                        "unavailable_features": ["nvme_smart:permission_limited"],
                        "last_checked_at": "2026-12-09T19:00:00Z",
                    },
                    "freshness": None,
                },
            ],
        },
        "/v1/probes/journal": {
            "api_version": "v1",
            "mode": "read_only",
            "generated_at": "2026-12-09T19:00:00Z",
            "probe": {
                "journal_scope": "user_only",
                "system_journal_policy_disabled": True,
                "user_journal_readable": True,
                "data_threshold_bytes": 256,
                "cached": True,
            },
        },
        "/v1/incidents": {
            "api_version": "v1",
            "mode": "read_only",
            "generated_at": "2026-12-09T19:00:00Z",
            "count": 1,
            "items": [
                {
                    "incident_id": "inc_net_001",
                    "fingerprint": "fp_net_001",
                    "rule_id": "network.listener.unidentified_wildcard",
                    "domain": "network",
                    "severity": "attention",
                    "title": "Unidentified wildcard listener on udp6:42328",
                    "explanation": "Permitted locally by FirewallD; external reachability not verified.",
                    "first_seen_at": "2026-12-09T18:00:00Z",
                    "last_seen_at": "2026-12-09T19:00:00Z",
                    "last_evaluated_at": "2026-12-09T19:00:00Z",
                    "occurrence_count": 3,
                    "status": "active",
                    "observation_ids": ["obs_net_1"],
                    "provenance": "/proc/net + FirewallD",
                    "confidence": "high",
                    "correlation_key": "service:gvfs-daemon.service",
                    "resolved_at": None,
                    "healthy_streak": 0,
                }
            ],
        },
        "/v1/incidents/inc_net_001": {
            "api_version": "v1",
            "mode": "read_only",
            "generated_at": "2026-12-09T19:00:00Z",
            "incident": {
                "incident_id": "inc_net_001",
                "fingerprint": "fp_net_001",
                "rule_id": "network.listener.unidentified_wildcard",
                "domain": "network",
                "severity": "attention",
                "title": "Unidentified wildcard listener on udp6:42328",
                "explanation": "Permitted locally by FirewallD; external reachability not verified.",
                "first_seen_at": "2026-12-09T18:00:00Z",
                "last_seen_at": "2026-12-09T19:00:00Z",
                "last_evaluated_at": "2026-12-09T19:00:00Z",
                "occurrence_count": 3,
                "status": "active",
                "observation_ids": ["obs_net_1"],
                "provenance": "/proc/net + FirewallD",
                "confidence": "high",
                "correlation_key": "service:gvfs-daemon.service",
                "resolved_at": None,
                "healthy_streak": 0,
            },
        },
        "/v1/observations": {
            "api_version": "v1",
            "mode": "read_only",
            "generated_at": "2026-12-09T19:00:00Z",
            "count": 2,
            "items": [
                {
                    "observation_id": "obs_sec_avc",
                    "domain": "security",
                    "feature": "audit_avc_visibility",
                    "observation_type": "state",
                    "value": None,
                    "unit": None,
                    "collected_at": "2026-12-09T19:00:00Z",
                    "source_timestamp": None,
                    "source_collector": "security",
                    "availability": "permission_limited",
                    "availability_reason": "Requires CAP_AUDIT_READ",
                    "freshness": {
                        "collected_at": "2026-12-09T18:55:00Z",
                        "last_success_at": "2026-12-09T18:55:00Z",
                        "age_seconds": 300.0,
                        "stale": True,
                        "stale_after_seconds": 180.0,
                        "interval_seconds": 60.0,
                    },
                    "confidence": "medium",
                    "provenance": "auditd",
                    "correlation_key": None,
                },
                {
                    "observation_id": "obs_net_wifi",
                    "domain": "network",
                    "feature": "network_connectivity",
                    "observation_type": "metric",
                    "value": {
                        "state": "connected_global",
                        "wifi_psk": "super-secret-wifi-pass",
                        "nested": {"authorization": "Bearer xyz"},
                    },
                    "unit": None,
                    "collected_at": "2026-12-09T19:00:00Z",
                    "source_timestamp": "2026-12-09T19:00:00Z",
                    "source_collector": "network",
                    "availability": "available",
                    "availability_reason": None,
                    "freshness": {
                        "collected_at": "2026-12-09T18:59:50Z",
                        "last_success_at": "2026-12-09T18:59:50Z",
                        "age_seconds": 10.0,
                        "stale": False,
                        "stale_after_seconds": 180.0,
                        "interval_seconds": 60.0,
                    },
                    "confidence": "high",
                    "provenance": "NetworkManager",
                    "correlation_key": "iface:wlp4s0",
                },
            ],
        },
    }
    for d in sorted(ALLOWED_DOMAINS):
        routes[f"/v1/health/domains/{d}"] = {
            "api_version": "v1",
            "mode": "read_only",
            "generated_at": "2026-12-09T19:00:00Z",
            "assessment": domains[d],
        }
    return routes


class TestM1E1RegistrationAndMcp(unittest.TestCase):
    def test_hermes_adapter_registers_all_six_tools_strictly(self) -> None:
        recorded: list[dict[str, Any]] = []

        class FakeCtx:
            def register_tool(self, **kwargs: Any) -> None:
                recorded.append(kwargs)

        svc = ConversationalToolService(_FakeDaemonClient(_sample_fixtures()))
        names = register_hermes_tools(FakeCtx(), service=svc)

        self.assertEqual(tuple(names), ALL_TOOL_NAMES)
        self.assertEqual(len(recorded), 6)
        for entry in recorded:
            self.assertEqual(entry["toolset"], TOOLSET_NAME)
            self.assertFalse(entry["override"])
            self.assertFalse(entry["is_async"])
            self.assertTrue(entry["description"])
            params = entry["schema"]["parameters"]
            self.assertEqual(params["type"], "object")
            self.assertIs(params["additionalProperties"], False)
            self.assertTrue(entry["check_fn"]())

        # Verify handler returns valid JSON string when invoked with Hermes kwargs
        overview_entry = next(e for e in recorded if e["name"] == TOOL_SYSTEM_OVERVIEW)
        raw_out = overview_entry["handler"]({}, task_id="t1", session_id="s1")
        parsed = json.loads(raw_out)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["overall_severity"], "attention")

    def test_mcp_server_exposes_identical_readonly_tools_and_rejects_unknown_methods(self) -> None:
        svc = ConversationalToolService(_FakeDaemonClient(_sample_fixtures()))
        mcp = FedoraIntelligenceMcpServer(svc)

        init_resp = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "fi-mcp")

        list_resp = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_resp is not None
        tools = list_resp["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(len(names), 7)
        self.assertEqual(names[:6], list(ALL_TOOL_NAMES))
        self.assertEqual(names[6], "fi_investigate")
        for tool in tools:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertFalse(tool["annotations"]["destructiveHint"])

        call_resp = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": TOOL_INCIDENT_DETAIL, "arguments": {"incident_id": "inc_net_001"}},
            }
        )
        assert call_resp is not None
        self.assertFalse(call_resp["result"]["isError"])
        self.assertEqual(call_resp["result"]["structuredContent"]["incident"]["incident_id"], "inc_net_001")

        bad_method = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 4, "method": "resources/write"})
        assert bad_method is not None
        self.assertEqual(bad_method["error"]["code"], -32601)


class TestM1E1FunctionalAndDataIntegrity(unittest.TestCase):
    def setUp(self) -> None:
        self.client = _FakeDaemonClient(_sample_fixtures())
        self.svc = ConversationalToolService(self.client)

    def test_system_overview_preserves_journal_policy_stale_and_unavailable_collectors(self) -> None:
        res = self.svc.execute(TOOL_SYSTEM_OVERVIEW, {})
        self.assertTrue(res["ok"])
        self.assertEqual(res["overall_severity"], "attention")
        self.assertEqual(res["active_incident_count"], 1)
        self.assertEqual(res["collector_availability"]["total"], 3)
        self.assertEqual(res["collector_availability"]["unavailable"], 1)
        self.assertEqual(res["freshness"]["stale_collectors"], ["hardware"])
        self.assertEqual(res["journal_policy"]["journal_scope"], "user_only")
        self.assertEqual(res["journal_policy"]["data_threshold_bytes"], 256)
        self.assertTrue(any("Stale telemetry" in x for x in res["limitations"]))

    def test_domain_health_all_six_domains_and_secret_redaction(self) -> None:
        for domain in sorted(ALLOWED_DOMAINS):
            res = self.svc.execute(TOOL_DOMAIN_HEALTH, {"domain": domain, "observation_limit": 5})
            self.assertTrue(res["ok"], f"Domain failed: {domain}")
            self.assertEqual(res["domain"], domain)
            self.assertIn("capability", res)
            self.assertIn("freshness", res)

        power = self.svc.execute(TOOL_DOMAIN_HEALTH, {"domain": "power"})
        self.assertEqual(power["findings"][0]["evidence"]["api_token"], "[redacted]")
        self.assertNotIn("leak_me_not", json.dumps(power))

        # Hardware is available capability yet stale freshness — strictly independent!
        hw = self.svc.execute(TOOL_DOMAIN_HEALTH, {"domain": "hardware"})
        self.assertEqual(hw["capability"]["status"], "available")
        self.assertTrue(hw["freshness"]["stale"])

    def test_active_incidents_and_incident_detail(self) -> None:
        res = self.svc.execute(
            TOOL_ACTIVE_INCIDENTS,
            {"domain": "network", "severity": "attention", "limit": 10},
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["returned"], 1)
        self.assertEqual(res["items"][0]["correlation_key"], "service:gvfs-daemon.service")

        detail = self.svc.execute(TOOL_INCIDENT_DETAIL, {"incident_id": "inc_net_001"})
        self.assertTrue(detail["ok"])
        self.assertEqual(detail["incident"]["status"], "active")

        missing = self.svc.execute(TOOL_INCIDENT_DETAIL, {"incident_id": "inc_does_not_exist"})
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["error"]["code"], "not_found")

    def test_observations_preserve_null_permission_limited_stale_and_redact_secrets(self) -> None:
        perm = self.svc.execute(TOOL_OBSERVATIONS, {"availability": "permission_limited"})
        self.assertTrue(perm["ok"])
        self.assertEqual(perm["returned"], 1)
        obs = perm["items"][0]
        self.assertIsNone(obs["value"])  # NEVER coerced to 0!
        self.assertEqual(obs["availability"], "permission_limited")
        self.assertTrue(obs["freshness"]["stale"])
        self.assertTrue(any("not zero" in note for note in perm["limitations"]))

        metric_only = self.svc.execute(TOOL_OBSERVATIONS, {"observation_type": "metric"})
        self.assertEqual(metric_only["returned"], 1)
        dumped = json.dumps(metric_only)
        self.assertNotIn("super-secret-wifi-pass", dumped)
        self.assertNotIn("Bearer xyz", dumped)
        self.assertIn("[redacted]", dumped)

    def test_collector_status_dynamic_counts_sanitized_errors_and_only_issues(self) -> None:
        res = self.svc.execute(TOOL_COLLECTOR_STATUS, {})
        self.assertTrue(res["ok"])
        # Proves count comes dynamically from backend (3), NOT hardcoded 9
        self.assertEqual(res["summary"]["total_known_collectors"], 3)
        self.assertEqual(res["summary"]["available"], 1)
        self.assertEqual(res["summary"]["degraded"], 1)
        self.assertEqual(res["summary"]["unavailable"], 1)
        self.assertEqual(res["summary"]["stale"], 1)

        hw = next(c for c in res["collectors"] if c["collector"] == "hardware")
        self.assertEqual(hw["availability"]["status"], "available")
        self.assertTrue(hw["freshness"]["stale"])
        self.assertNotIn("Traceback", hw["freshness"]["last_error"])
        self.assertNotIn("/home/husain", hw["freshness"]["last_error"])
        self.assertNotIn("abc123", hw["freshness"]["last_error"])

        unknown = self.svc.execute(TOOL_COLLECTOR_STATUS, {"collector": "nonexistent_col"})
        self.assertFalse(unknown["ok"])
        self.assertEqual(unknown["error"]["code"], "unsupported_capability")


class TestM1E1SecurityAndFailureHandling(unittest.TestCase):
    def test_route_allowlist_and_input_validation_reject_untrusted_inputs(self) -> None:
        self.assertTrue(is_allowed_daemon_path("/v1/health/system"))
        self.assertTrue(is_allowed_daemon_path("/v1/health/domains/hardware"))
        self.assertTrue(is_allowed_daemon_path("/v1/incidents/inc_01"))
        self.assertFalse(is_allowed_daemon_path("http://127.0.0.1:8080/v1/status"))
        self.assertFalse(is_allowed_daemon_path("/v1/health/domains/root"))
        self.assertFalse(is_allowed_daemon_path("/v1/incidents/../status"))
        self.assertFalse(is_allowed_daemon_path("/v1/status\r\nX-Injected: 1"))

        svc = ConversationalToolService(_FakeDaemonClient(_sample_fixtures()))
        # Prompt-injected unexpected kwargs rejected
        r1 = svc.execute(TOOL_SYSTEM_OVERVIEW, {"shell": "whoami"})
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["error"]["code"], "invalid_arguments")

        # Unsupported domain
        r2 = svc.execute(TOOL_DOMAIN_HEALTH, {"domain": "kernel_root"})
        self.assertFalse(r2["ok"])
        self.assertEqual(r2["error"]["code"], "unsupported_domain")

        # Out-of-bounds limit & bool-as-int
        over_limit = svc.execute(TOOL_ACTIVE_INCIDENTS, {"limit": 500})
        bool_limit = svc.execute(TOOL_ACTIVE_INCIDENTS, {"limit": True})
        self.assertEqual(over_limit["error"]["code"], "invalid_arguments")
        self.assertEqual(bool_limit["error"]["code"], "invalid_arguments")

        # Path traversal incident ID
        r3 = svc.execute(TOOL_INCIDENT_DETAIL, {"incident_id": "../../etc/passwd"})
        self.assertFalse(r3["ok"])
        self.assertEqual(r3["error"]["code"], "invalid_arguments")

        # Redaction helpers
        self.assertEqual(redact_value({"token": "x", "count": None}), {"token": "[redacted]", "count": None})
        scrubbed = sanitize_error_text("Failed opening /home/alice/secret.key password=123")
        assert scrubbed is not None
        self.assertNotIn("/home/alice", scrubbed)
        self.assertNotIn("123", scrubbed)

    def test_static_security_audit_no_shell_sql_dbus_journal_or_writes(self) -> None:
        forbidden_imports = {"subprocess", "sqlite3", "dbus_next", "systemd", "shutil", "ctypes"}
        forbidden_calls = {"eval", "exec", "system", "popen"}
        target_dirs = [
            REPO_ROOT / "src" / "fedora_intelligence" / "conversational",
            REPO_ROOT / "src" / "fedora_intelligence" / "mcp",
        ]
        files = [p for d in target_dirs for p in d.glob("*.py")]
        self.assertGreaterEqual(len(files), 7)

        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_imports, f"{path}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden_imports, f"{path}: {node.module}")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        self.assertNotIn(node.func.id, forbidden_calls, f"{path}: {node.func.id}")
                    elif isinstance(node.func, ast.Attribute):
                        self.assertNotIn(node.func.attr, forbidden_calls, f"{path}: {node.func.attr}")

    def test_real_unix_socket_offline_timeout_and_malformed_json_errors(self) -> None:
        # 1. Missing socket -> daemon_offline without leaking local path
        missing_sock = Path(tempfile.gettempdir()) / "fi_m1e1_nonexistent_test.sock"
        missing_sock.unlink(missing_ok=True)
        svc_off = ConversationalToolService(ReadOnlyDaemonClient(socket_path=missing_sock))
        off_res = svc_off.execute(TOOL_SYSTEM_OVERVIEW, {})
        self.assertFalse(off_res["ok"])
        self.assertEqual(off_res["error"]["code"], "daemon_offline")
        self.assertNotIn(str(missing_sock), off_res["error"]["message"])

        # 2. Live AF_UNIX fault server: timeout & malformed JSON
        with tempfile.TemporaryDirectory(prefix="fi_m1e1_") as td:
            sock_timeout = Path(td) / "timeout.sock"
            srv1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv1.bind(str(sock_timeout))
            srv1.listen(1)

            def _hang_once() -> None:
                try:
                    conn, _ = srv1.accept()
                    time.sleep(0.6)
                    conn.close()
                except OSError:
                    pass
                finally:
                    srv1.close()

            t1 = threading.Thread(target=_hang_once, daemon=True)
            t1.start()
            to_client = ReadOnlyDaemonClient(socket_path=sock_timeout, timeout_seconds=0.25)
            svc_to = ConversationalToolService(to_client)
            to_res = svc_to.execute(TOOL_SYSTEM_OVERVIEW, {})
            t1.join(timeout=2.0)
            self.assertFalse(to_res["ok"])
            self.assertEqual(to_res["error"]["code"], "timeout")

            sock_bad = Path(td) / "bad.sock"
            srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv2.bind(str(sock_bad))
            srv2.listen(1)

            def _bad_json_once() -> None:
                try:
                    conn, _ = srv2.accept()
                    conn.recv(1024)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nnot-json!")
                    conn.close()
                except OSError:
                    pass
                finally:
                    srv2.close()

            t2 = threading.Thread(target=_bad_json_once, daemon=True)
            t2.start()
            svc_bad = ConversationalToolService(ReadOnlyDaemonClient(socket_path=sock_bad))
            bad_res = svc_bad.execute(TOOL_SYSTEM_OVERVIEW, {})
            t2.join(timeout=2.0)
            self.assertFalse(bad_res["ok"])
            self.assertEqual(bad_res["error"]["code"], "malformed_response")

    def test_all_tool_schemas_have_unique_names_and_strict_bounds(self) -> None:
        self.assertEqual(len(ALL_TOOL_NAMES), 6)
        self.assertEqual(set(TOOL_SCHEMAS.keys()), set(ALL_TOOL_NAMES))
        for name, schema in TOOL_SCHEMAS.items():
            self.assertEqual(schema["name"], name)
            self.assertIs(schema["parameters"]["additionalProperties"], False)


if __name__ == "__main__":
    unittest.main()
