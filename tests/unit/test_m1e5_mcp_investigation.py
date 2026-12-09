"""Comprehensive M1-E5.1 tests for isolated 7-tool MCP investigation integration.

Verifies `InvestigationMcpServer` (`tools/list`, `tools/call`, stdio framing, argument
validation, real AF_UNIX fault injection, annotations, security AST audit, and isolation
from default 6-tool `FedoraIntelligenceMcpServer`). Stdlib `unittest` only — runs cleanly
in `.venv` (Python 3.15) and Hermes isolated Python 3.14 (`-I`) from `/tmp`.
"""

from __future__ import annotations

import ast
import http.server
import io
import json
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from fedora_intelligence.conversational import (
    ALL_TOOL_NAMES,
    TOOL_SCHEMAS,
    ConversationalToolService,
    DaemonClientError,
    ReadOnlyDaemonClient,
)
from fedora_intelligence.conversational.m1e3 import (
    INVESTIGATE_TOOL_SCHEMA,
    TOOL_INVESTIGATE,
    build_m1e3_mcp_tool_definition,
)
from fedora_intelligence.mcp import (
    CANONICAL_MCP_TOOL_NAMES,
    FedoraIntelligenceMcpServer,
    create_mcp_server,
)
from fedora_intelligence.mcp.m1e5_server import (
    M1E5_MCP_TOOL_NAMES,
    InvestigationMcpServer,
    create_m1e5_mcp_server,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MCP_DIR = REPO_ROOT / "src" / "fedora_intelligence" / "mcp"


def _mcp_request(req_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}


def _mcp_call(
    server: InvestigationMcpServer,
    tool_name: str,
    arguments: Any = None,
    req_id: int = 1,
) -> dict[str, Any]:
    params: dict[str, Any] = {"name": tool_name}
    if arguments is not None:
        params["arguments"] = arguments
    resp = server.handle_jsonrpc(_mcp_request(req_id, "tools/call", params))
    assert resp is not None
    return resp


def _fixtures() -> dict[str, Any]:
    now = "2026-12-09T20:55:00Z"
    domains = {
        "hardware": {
            "severity": "healthy",
            "summary": "hardware health is healthy",
            "stale": False,
            "observation_count": 1,
            "confidence": "high",
            "evaluated_at": now,
            "data_quality_notes": [],
            "findings": [],
        },
        "power": {
            "severity": "attention",
            "summary": "power health is attention: battery wear 60.2%",
            "stale": False,
            "observation_count": 1,
            "confidence": "high",
            "evaluated_at": now,
            "data_quality_notes": [],
            "findings": [
                {
                    "rule_id": "power.battery.wear_attention",
                    "severity": "attention",
                    "is_incident_candidate": False,
                    "title": "Battery wear below 70%",
                    "explanation": "Full charge is 60.2% of design capacity.",
                    "confidence": "high",
                    "provenance": "org.freedesktop.UPower",
                    "observation_ids": ["obs_power_1"],
                    "evidence": {"capacity_percent": 60.2, "secret_token": "LEAK_ME_NOT"},
                }
            ],
        },
        "storage": {
            "severity": "healthy",
            "summary": "storage health is healthy",
            "stale": True,
            "observation_count": 1,
            "confidence": "medium",
            "evaluated_at": now,
            "data_quality_notes": ["Snapper snapshots permission-limited"],
            "findings": [],
        },
        "network": {
            "severity": "healthy",
            "summary": "network health is healthy",
            "stale": False,
            "observation_count": 1,
            "confidence": "high",
            "evaluated_at": now,
            "data_quality_notes": [],
            "findings": [],
        },
        "security": {
            "severity": "healthy",
            "summary": "security health is healthy",
            "stale": False,
            "observation_count": 2,
            "confidence": "medium",
            "evaluated_at": now,
            "data_quality_notes": ["Audit/AVC record visibility is permission_limited"],
            "findings": [],
        },
        "services": {
            "severity": "warning",
            "summary": "services health is warning: failed user unit",
            "stale": False,
            "observation_count": 2,
            "confidence": "high",
            "evaluated_at": now,
            "data_quality_notes": [],
            "findings": [
                {
                    "rule_id": "services.user.unit_failed",
                    "severity": "warning",
                    "is_incident_candidate": True,
                    "title": "Failed systemd user unit: xdg-document-portal.service",
                    "explanation": "Unit xdg-document-portal.service is failed.",
                    "confidence": "high",
                    "provenance": "org.freedesktop.systemd1 (user)",
                    "observation_ids": ["obs_svc_1", "obs_svc_archived"],
                    "evidence": {"unit": "xdg-document-portal.service"},
                }
            ],
        },
    }
    collectors = [
        {
            "collector": dom,
            "capability": {
                "status": "degraded" if dom == "storage" else "available",
                "reason": "Snapper D-Bus denied" if dom == "storage" else None,
                "available_features": [f"{dom}_core"],
                "unavailable_features": ["snapper_snapshots"] if dom == "storage" else [],
                "missing_permissions": ["CAP_AUDIT_READ"] if dom == "security" else [],
                "last_checked_at": now,
            },
            "freshness": {
                "stale": dom == "storage",
                "age_seconds": 950.0 if dom == "storage" else 12.0,
                "interval_seconds": 300.0 if dom == "storage" else 30.0,
                "stale_after_seconds": 600.0 if dom == "storage" else 90.0,
                "last_success_at": now,
                "collected_at": now,
                "last_duration_ms": 20.0,
                "consecutive_failures": 1 if dom == "storage" else 0,
                "last_error": None,
            },
        }
        for dom in sorted(domains)
    ]
    collectors.append(
        {
            "collector": "journal_probe",
            "capability": {
                "status": "available",
                "reason": "System journal disabled by policy (FI_JOURNAL_SCOPE=user_only)",
                "available_features": ["user_journal"],
                "unavailable_features": ["system_journal"],
                "missing_permissions": [],
                "last_checked_at": now,
            },
            "freshness": {
                "stale": None,
                "age_seconds": None,
                "interval_seconds": 300.0,
                "stale_after_seconds": None,
                "last_success_at": None,
                "collected_at": None,
                "last_duration_ms": None,
                "consecutive_failures": 0,
                "last_error": None,
            },
        }
    )
    incidents = [
        {
            "incident_id": "inc_svc_001",
            "rule_id": "services.user.unit_failed",
            "domain": "services",
            "severity": "warning",
            "status": "active",
            "title": "Failed systemd user unit: xdg-document-portal.service",
            "explanation": "Unit xdg-document-portal.service is failed.",
            "first_seen_at": "2026-12-09T18:04:30Z",
            "last_seen_at": now,
            "last_evaluated_at": now,
            "resolved_at": None,
            "occurrence_count": 500,
            "healthy_streak": 0,
            "fingerprint": "fp_svc_001",
            "correlation_key": "service:xdg-document-portal.service",
            "observation_ids": ["obs_svc_1", "obs_svc_archived", "obs_svc_pruned"],
            "confidence": "high",
            "provenance": "org.freedesktop.systemd1 (user)",
        }
    ]
    observations = [
        {
            "observation_id": "obs_sec_selinux",
            "domain": "security",
            "feature": "selinux_status",
            "observation_type": "state",
            "availability": "available",
            "availability_reason": None,
            "value": {"enabled": True, "mode": "enforcing", "policy": "targeted"},
            "unit": None,
            "provenance": "/sys/fs/selinux",
            "freshness": {
                "stale": False,
                "age_seconds": 10.0,
                "interval_seconds": 60.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_sec_avc",
            "domain": "security",
            "feature": "audit_avc_visibility",
            "observation_type": "state",
            "availability": "permission_limited",
            "availability_reason": "CAP_AUDIT_READ required and FI_JOURNAL_SCOPE=user_only",
            "value": None,
            "unit": None,
            "provenance": "audit/journal",
            "freshness": {
                "stale": False,
                "age_seconds": 10.0,
                "interval_seconds": 60.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_svc_1",
            "domain": "services",
            "feature": "user_unit_state",
            "observation_type": "state",
            "availability": "available",
            "availability_reason": None,
            "value": {"unit": "xdg-document-portal.service", "pid": None, "api_key": "HIDE_THIS"},
            "unit": None,
            "provenance": "org.freedesktop.systemd1 (user)",
            "freshness": {
                "stale": False,
                "age_seconds": 8.0,
                "interval_seconds": 30.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_svc_ctx",
            "domain": "services",
            "feature": "user_manager_summary",
            "observation_type": "metric",
            "availability": "available",
            "availability_reason": None,
            "value": {"failed_count": 1},
            "unit": "count",
            "provenance": "org.freedesktop.systemd1 (user)",
            "freshness": {
                "stale": False,
                "age_seconds": 8.0,
                "interval_seconds": 30.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_storage_snap",
            "domain": "storage",
            "feature": "snapper_snapshots",
            "observation_type": "state",
            "availability": "permission_limited",
            "availability_reason": "Snapper D-Bus denied",
            "value": None,
            "unit": None,
            "provenance": "org.opensuse.Snapper",
            "freshness": {
                "stale": True,
                "age_seconds": 950.0,
                "interval_seconds": 300.0,
                "last_success_at": now,
            },
        },
    ]
    archived_obs = {
        "obs_svc_archived": {
            "observation_id": "obs_svc_archived",
            "domain": "services",
            "feature": "user_unit_state",
            "observation_type": "state",
            "availability": "available",
            "availability_reason": None,
            "value": {"unit": "xdg-document-portal.service", "state": "failed"},
            "unit": None,
            "provenance": "org.freedesktop.systemd1 (user)",
            "freshness": {
                "stale": False,
                "age_seconds": 45.0,
                "interval_seconds": 30.0,
                "last_success_at": now,
            },
        }
    }
    return {
        "now": now,
        "domains": domains,
        "collectors": collectors,
        "incidents": incidents,
        "observations": observations,
        "archived_obs": archived_obs,
    }


class _FakeDaemonClient(ReadOnlyDaemonClient):
    def __init__(
        self,
        *,
        faults: dict[str, DaemonClientError] | None = None,
    ) -> None:
        super().__init__()
        self._fx = _fixtures()
        self._faults = faults or {}

    def get_json(self, path: str, query: dict[str, Any] | None = None) -> dict[str, Any]:
        if path in self._faults:
            raise self._faults[path]
        now = self._fx["now"]
        if path == "/v1/health/system":
            return {
                "overall_severity": "warning",
                "confidence": "high",
                "evaluated_at": now,
                "summary": "System health is warning (power=attention, services=warning)",
                "psi_thresholds_enabled": False,
                "active_incident_count": len(self._fx["incidents"]),
                "domains": {
                    d: {k: v for k, v in data.items() if k != "findings"}
                    for d, data in self._fx["domains"].items()
                },
            }
        if path == "/v1/overview":
            return {
                "host_metrics": {
                    "hostname": "ThinkPad",
                    "os_pretty_name": "Fedora Linux 45",
                    "kernel_release": "7.3.8",
                    "uptime_seconds": 30000.0,
                    "cpu_usage_percent": 18.0,
                    "mem_used_percent": 44.0,
                    "mem_total_bytes": 16_000_000_000,
                    "mem_available_bytes": 9_000_000_000,
                },
                "journal_probe": {
                    "journal_scope": "user_only",
                    "system_journal_policy_disabled": True,
                    "user_journal_readable": True,
                    "data_threshold_bytes": 256,
                    "cached": True,
                },
            }
        if path == "/v1/probes/journal":
            return {
                "probe": {
                    "journal_scope": "user_only",
                    "system_journal_policy_disabled": True,
                    "user_journal_readable": True,
                    "data_threshold_bytes": 256,
                    "cached": True,
                }
            }
        if path == "/v1/capabilities/freshness":
            return {"generated_at": now, "collectors": self._fx["collectors"]}
        if path.startswith("/v1/health/domains/"):
            dom = path[len("/v1/health/domains/") :]
            if dom not in self._fx["domains"]:
                raise DaemonClientError("not_found", f"Unknown domain {dom}", 404)
            return {"assessment": self._fx["domains"][dom]}
        if path == "/v1/incidents":
            items = list(self._fx["incidents"])
            if query and query.get("domain"):
                items = [i for i in items if i["domain"] == query["domain"]]
            limit = int((query or {}).get("limit", 25))
            return {"generated_at": now, "count": len(items), "items": items[:limit]}
        if path.startswith("/v1/incidents/"):
            iid = path[len("/v1/incidents/") :]
            for inc in self._fx["incidents"]:
                if inc["incident_id"] == iid:
                    return {"generated_at": now, "incident": inc}
            raise DaemonClientError("not_found", f"Incident '{iid}' not found.", 404)
        if path == "/v1/observations":
            items = list(self._fx["observations"])
            if query and query.get("domain"):
                items = [o for o in items if o["domain"] == query["domain"]]
            limit = int((query or {}).get("limit", 25))
            return {"generated_at": now, "items": items[:limit]}
        if path.startswith("/v1/observations/"):
            oid = path[len("/v1/observations/") :]
            if oid in self._fx["archived_obs"]:
                return {"generated_at": now, "observation": self._fx["archived_obs"][oid]}
            raise DaemonClientError("not_found", f"Observation '{oid}' not found.", 404)
        raise DaemonClientError("not_found", f"Unhandled route: {path}", 404)


class _UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True


class TestM1E5McpProtocolAndComposition(unittest.TestCase):
    def test_tools_list_exposes_exact_seven_tools_annotations_and_shared_service(self) -> None:
        client = _FakeDaemonClient()
        srv = create_m1e5_mcp_server(client=client)

        # Single shared service & client (zero duplicate monitoring/HTTP stack)
        self.assertIs(srv.investigation_service.conversational_service, srv.conversational_service)
        self.assertIs(srv.investigation_service.client, client)

        # Zero divergence: canonical server and M1-E5.1 alias are the exact same implementation
        self.assertIs(InvestigationMcpServer, FedoraIntelligenceMcpServer)
        self.assertIs(create_m1e5_mcp_server, create_mcp_server)
        self.assertEqual(M1E5_MCP_TOOL_NAMES, CANONICAL_MCP_TOOL_NAMES)
        self.assertEqual(len(ALL_TOOL_NAMES), 6)

        # Canonical FedoraIntelligenceMcpServer exposes exact 7 tools via MCP tools/list
        resp = srv.handle_jsonrpc(_mcp_request(1, "tools/list"))
        assert resp is not None
        tools = resp["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(len(tools), 7)
        self.assertEqual(len(set(names)), 7)
        self.assertEqual(names.count(TOOL_INVESTIGATE), 1)
        self.assertEqual(names, list(CANONICAL_MCP_TOOL_NAMES))

        expected_annotations = {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
        for tool_def in tools:
            self.assertEqual(tool_def["annotations"], expected_annotations)
            self.assertIs(tool_def["inputSchema"]["additionalProperties"], False)

        # Exact schema/description parity for all 6 M1-E1 tools and M1-E3 fi_investigate
        by_name = {t["name"]: t for t in tools}
        for m1e1_name in ALL_TOOL_NAMES:
            self.assertEqual(by_name[m1e1_name]["description"], TOOL_SCHEMAS[m1e1_name]["description"])
            self.assertEqual(by_name[m1e1_name]["inputSchema"], TOOL_SCHEMAS[m1e1_name]["parameters"])
        self.assertEqual(by_name[TOOL_INVESTIGATE], build_m1e3_mcp_tool_definition())
        self.assertEqual(by_name[TOOL_INVESTIGATE]["inputSchema"], INVESTIGATE_TOOL_SCHEMA["parameters"])

    def test_existing_six_mcp_tools_unchanged_parity(self) -> None:
        client = _FakeDaemonClient()
        base_srv = FedoraIntelligenceMcpServer(ConversationalToolService(client))
        cand_srv = create_m1e5_mcp_server(client=client)

        cases: list[tuple[str, dict[str, Any]]] = [
            ("fi_get_system_overview", {}),
            ("fi_get_domain_health", {"domain": "security", "include_observations": True}),
            ("fi_get_active_incidents", {"limit": 10}),
            ("fi_get_incident_detail", {"incident_id": "inc_svc_001"}),
            ("fi_get_observations", {"domain": "security", "limit": 10}),
            ("fi_get_collector_status", {"only_issues": False}),
        ]
        for idx, (tool_name, args) in enumerate(cases, start=1):
            req = _mcp_request(idx, "tools/call", {"name": tool_name, "arguments": args})
            base_resp = base_srv.handle_jsonrpc(req)
            cand_resp = cand_srv.handle_jsonrpc(req)
            assert base_resp is not None and cand_resp is not None
            self.assertFalse(cand_resp["result"]["isError"])
            self.assertEqual(
                cand_resp["result"]["structuredContent"],
                base_resp["result"]["structuredContent"],
            )
            self.assertEqual(
                json.loads(cand_resp["result"]["content"][0]["text"]),
                cand_resp["result"]["structuredContent"],
            )

    def test_tools_call_fi_investigate_all_three_targets(self) -> None:
        srv = create_m1e5_mcp_server(client=_FakeDaemonClient())

        # A. System investigation
        r_sys = _mcp_call(srv, TOOL_INVESTIGATE, {"target": "system"}, req_id=10)
        self.assertFalse(r_sys["result"]["isError"])
        sys_data = r_sys["result"]["structuredContent"]
        self.assertTrue(sys_data["ok"])
        self.assertEqual(sys_data["investigation"]["target"], "system")
        self.assertEqual(sys_data["summary"]["overall_severity"], "warning")
        self.assertTrue(sys_data["findings"])
        self.assertTrue(sys_data["incidents"])
        self.assertTrue(sys_data["limitations"]["journal_restrictions"])
        self.assertNotIn("LEAK_ME_NOT", r_sys["result"]["content"][0]["text"])
        self.assertNotIn("HIDE_THIS", r_sys["result"]["content"][0]["text"])

        # B. Security domain investigation
        r_sec = _mcp_call(srv, TOOL_INVESTIGATE, {"target": "domain", "domain": "security"}, req_id=11)
        self.assertFalse(r_sec["result"]["isError"])
        sec_data = r_sec["result"]["structuredContent"]
        self.assertEqual(sec_data["summary"]["overall_severity"], "healthy")
        obs_by_feat = {o["feature"]: o for o in sec_data["observations"]}
        self.assertEqual(obs_by_feat["selinux_status"]["value"]["mode"], "enforcing")
        self.assertEqual(obs_by_feat["audit_avc_visibility"]["availability"], "permission_limited")
        self.assertIsNone(obs_by_feat["audit_avc_visibility"]["value"])
        self.assertTrue(
            any("FI_JOURNAL_SCOPE=user_only" in x for x in sec_data["limitations"]["journal_restrictions"])
        )

        # C. Incident investigation
        r_inc = _mcp_call(
            srv,
            TOOL_INVESTIGATE,
            {"target": "incident", "incident_id": "inc_svc_001"},
            req_id=12,
        )
        self.assertFalse(r_inc["result"]["isError"])
        inc_data = r_inc["result"]["structuredContent"]
        obs_by_id = {o["observation_id"]: o for o in inc_data["observations"]}
        self.assertEqual(obs_by_id["obs_svc_1"]["evidence_kind"], "linked_observation")
        self.assertEqual(obs_by_id["obs_svc_archived"]["evidence_kind"], "linked_observation")
        self.assertEqual(obs_by_id["obs_svc_ctx"]["evidence_kind"], "contextual_observation")
        self.assertEqual(
            obs_by_id["obs_svc_ctx"]["relationship"],
            "contextual_domain_evidence_not_confirmed_cause",
        )
        self.assertTrue(any("1 of 3" in m for m in inc_data["limitations"]["missing_relationships"]))

    def test_stdio_framing_lifecycle_and_errors(self) -> None:
        srv = create_m1e5_mcp_server(client=_FakeDaemonClient())
        input_lines = "\n".join(
            [
                json.dumps(_mcp_request(1, "initialize")),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps(_mcp_request(2, "ping")),
                json.dumps(_mcp_request(3, "tools/list")),
                json.dumps(
                    _mcp_request(
                        4,
                        "tools/call",
                        {"name": TOOL_INVESTIGATE, "arguments": {"target": "system"}},
                    )
                ),
                "{broken-json",
                json.dumps(["not-a-dict"]),
            ]
        ) + "\n"
        out = io.StringIO()
        srv.run_stdio(stdin=io.StringIO(input_lines), stdout=out)
        responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        # 6 responses (notification emits none)
        self.assertEqual(len(responses), 6)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "fi-mcp")
        self.assertEqual(responses[1]["result"], {})
        self.assertEqual(len(responses[2]["result"]["tools"]), 7)
        self.assertFalse(responses[3]["result"]["isError"])
        self.assertEqual(responses[4]["error"]["code"], -32700)
        self.assertEqual(responses[5]["error"]["code"], -32600)


class TestM1E5ValidationFaultInjectionAndSecurity(unittest.TestCase):
    def test_argument_and_protocol_validation_never_leaks_tracebacks(self) -> None:
        srv = create_m1e5_mcp_server(client=_FakeDaemonClient())
        invalid_args: list[Any] = [
            {"target": "invalid_target"},
            {"target": "domain"},
            {"target": "incident"},
            {"target": "domain", "domain": "not_a_domain"},
            {"target": "incident", "incident_id": "../etc/passwd"},
            {"target": "system", "extra_field": 123},
            {"target": "system", "observation_limit": 0},
            {"target": "system", "observation_limit": 51},
            {"target": "system", "incident_limit": 0},
            {"target": "system", "incident_limit": 51},
            {"target": "system", "observation_limit": True},
            "not-an-object",
            ["also-not-an-object"],
        ]
        for idx, bad in enumerate(invalid_args, start=1):
            resp = _mcp_call(srv, TOOL_INVESTIGATE, bad, req_id=idx)
            self.assertTrue(resp["result"]["isError"], f"Expected isError for {bad!r}")
            body = resp["result"]["structuredContent"]
            self.assertFalse(body["ok"])
            self.assertIn(body["error"]["code"], {"invalid_arguments", "unsupported_domain"})
            self.assertNotIn("Traceback", json.dumps(resp))

        # Protocol-level invalid calls
        bad_name = srv.handle_jsonrpc(_mcp_request(100, "tools/call", {"name": ""}))
        assert bad_name is not None
        self.assertEqual(bad_name["error"]["code"], -32602)

        bad_params = srv.handle_jsonrpc(
            {"jsonrpc": "2.0", "id": 101, "method": "tools/call", "params": "bad"}
        )
        assert bad_params is not None
        self.assertEqual(bad_params["error"]["code"], -32602)

        bad_method = srv.handle_jsonrpc(_mcp_request(102, "tools/write_something"))
        assert bad_method is not None
        self.assertEqual(bad_method["error"]["code"], -32601)

        unknown_tool = _mcp_call(srv, "fi_nonexistent_tool", {}, req_id=103)
        self.assertTrue(unknown_tool["result"]["isError"])
        self.assertEqual(
            unknown_tool["result"]["structuredContent"]["error"]["code"],
            "unsupported_capability",
        )

    def test_partial_failure_stale_and_permission_limited_faults(self) -> None:
        # Partial endpoint failure preserves valid evidence with explicit limitations
        srv_partial = create_m1e5_mcp_server(
            client=_FakeDaemonClient(
                faults={
                    "/v1/observations": DaemonClientError("timeout", "Timed out reading observations.", 504),
                    "/v1/incidents": DaemonClientError("malformed_response", "Invalid payload.", 502),
                }
            )
        )
        resp = _mcp_call(srv_partial, TOOL_INVESTIGATE, {"target": "system"})
        self.assertFalse(resp["result"]["isError"])
        data = resp["result"]["structuredContent"]
        self.assertEqual(data["investigation"]["status"], "partial")
        self.assertEqual(data["summary"]["overall_severity"], "warning")
        self.assertEqual(len(data["limitations"]["partial_evidence_errors"]), 2)

        # Storage stale + permission_limited observation
        srv_ok = create_m1e5_mcp_server(client=_FakeDaemonClient())
        r_st = _mcp_call(srv_ok, TOOL_INVESTIGATE, {"target": "domain", "domain": "storage"})
        st_data = r_st["result"]["structuredContent"]
        self.assertTrue(st_data["limitations"]["stale_data"])
        self.assertTrue(st_data["limitations"]["permission_limited"])
        self.assertIsNone(st_data["observations"][0]["value"])

        # Missing incident returns controlled MCP error
        r_miss = _mcp_call(srv_ok, TOOL_INVESTIGATE, {"target": "incident", "incident_id": "inc_missing"})
        self.assertTrue(r_miss["result"]["isError"])
        self.assertEqual(r_miss["result"]["structuredContent"]["error"]["code"], "not_found")

        # Permission-limited daemon socket
        srv_perm = create_m1e5_mcp_server(
            client=_FakeDaemonClient(
                faults={"/v1/health/system": DaemonClientError("permission_limited", "Socket denied.", 403)}
            )
        )
        r_perm = _mcp_call(srv_perm, TOOL_INVESTIGATE, {"target": "system"})
        self.assertTrue(r_perm["result"]["isError"])
        self.assertEqual(r_perm["result"]["structuredContent"]["error"]["code"], "permission_limited")

    def test_real_unix_socket_offline_refused_timeout_malformed_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fi-m1e5-sock-") as tmp:
            # 1. Daemon offline (missing socket)
            missing = Path(tmp) / "missing.sock"
            srv_off = create_m1e5_mcp_server(client=ReadOnlyDaemonClient(socket_path=missing))
            r_off = _mcp_call(srv_off, TOOL_INVESTIGATE, {"target": "system"})
            self.assertTrue(r_off["result"]["isError"])
            self.assertEqual(r_off["result"]["structuredContent"]["error"]["code"], "daemon_offline")

            # 2. AF_UNIX connection refused (bound but closed socket file)
            refused = Path(tmp) / "refused.sock"
            raw_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            raw_sock.bind(str(refused))
            raw_sock.close()
            srv_ref = create_m1e5_mcp_server(client=ReadOnlyDaemonClient(socket_path=refused))
            r_ref = _mcp_call(srv_ref, TOOL_INVESTIGATE, {"target": "system"})
            self.assertTrue(r_ref["result"]["isError"])
            self.assertEqual(r_ref["result"]["structuredContent"]["error"]["code"], "daemon_offline")

            # 3. Real AF_UNIX HTTP fault server for malformed JSON, oversized payload, timeout, 404
            fault_sock = Path(tmp) / "fault.sock"
            mode = {"kind": "malformed"}

            class FaultHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    kind = mode["kind"]
                    if kind == "timeout":
                        time.sleep(0.55)
                        return
                    if kind == "not_found":
                        body = b'{"message":"Resource not found"}'
                        self.send_response(404)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    body = (
                        b"{not-json"
                        if kind == "malformed"
                        else b'{"pad":"' + (b"x" * 10000) + b'"}'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, format: str, *args: Any) -> None:
                    _ = (format, args)

            http_srv = _UnixHTTPServer(str(fault_sock), FaultHandler)
            thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
            thread.start()
            try:
                client = ReadOnlyDaemonClient(
                    socket_path=fault_sock,
                    timeout_seconds=0.25,
                    max_response_bytes=4096,
                )
                srv = create_m1e5_mcp_server(client=client)

                mode["kind"] = "malformed"
                r_mal = _mcp_call(srv, TOOL_INVESTIGATE, {"target": "domain", "domain": "hardware"})
                self.assertEqual(r_mal["result"]["structuredContent"]["error"]["code"], "malformed_response")

                mode["kind"] = "oversized"
                r_big = _mcp_call(srv, TOOL_INVESTIGATE, {"target": "domain", "domain": "hardware"})
                self.assertEqual(r_big["result"]["structuredContent"]["error"]["code"], "malformed_response")
                self.assertIn(
                    "payload size",
                    r_big["result"]["structuredContent"]["error"]["message"].lower(),
                )

                mode["kind"] = "not_found"
                r_404 = _mcp_call(srv, TOOL_INVESTIGATE, {"target": "incident", "incident_id": "inc_404"})
                self.assertEqual(r_404["result"]["structuredContent"]["error"]["code"], "not_found")

                mode["kind"] = "timeout"
                r_to = _mcp_call(srv, TOOL_INVESTIGATE, {"target": "domain", "domain": "hardware"})
                self.assertEqual(r_to["result"]["structuredContent"]["error"]["code"], "timeout")
            finally:
                http_srv.shutdown()
                http_srv.server_close()
                thread.join(timeout=2.0)

    def test_static_ast_security_audit_all_mcp_modules_stdlib_only_readonly(self) -> None:
        forbidden_imports = {
            "subprocess",
            "sqlite3",
            "dbus_next",
            "systemd",
            "httpx",
            "requests",
            "urllib",
            "pydantic",
            "fastapi",
            "shutil",
        }
        forbidden_calls = {"eval", "exec", "compile", "system", "popen", "Popen"}
        mcp_files = sorted(MCP_DIR.glob("*.py"))
        self.assertGreaterEqual(len(mcp_files), 4)

        for py_file in mcp_files:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden_imports, str(py_file))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden_imports, str(py_file))
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        self.assertNotIn(node.func.id, forbidden_calls, str(py_file))
                    elif isinstance(node.func, ast.Attribute):
                        self.assertNotIn(node.func.attr, forbidden_calls, str(py_file))

            for verb in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"'):
                self.assertNotIn(verb, source, str(py_file))

    def test_real_subprocess_fi_mcp_stdio_lifecycle_from_tmp(self) -> None:
        fake_client = _FakeDaemonClient()

        with tempfile.TemporaryDirectory(prefix="fi-mcp-subproc-") as tmp:
            sock_path = Path(tmp) / "daemon.sock"

            class MockDaemonHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    raw_path = self.path
                    base_path, _, qs = raw_path.partition("?")
                    query: dict[str, Any] = {}
                    if qs:
                        for pair in qs.split("&"):
                            if "=" in pair:
                                k, v = pair.split("=", 1)
                                query[k] = v
                    try:
                        payload = fake_client.get_json(base_path, query or None)
                        body = json.dumps(payload).encode("utf-8")
                        self.send_response(200)
                    except DaemonClientError as exc:
                        body = json.dumps({"message": exc.message}).encode("utf-8")
                        self.send_response(exc.status_code or 404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, format: str, *args: Any) -> None:
                    _ = (format, args)

            http_srv = _UnixHTTPServer(str(sock_path), MockDaemonHandler)
            thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
            thread.start()
            try:
                fi_mcp_bin = REPO_ROOT / ".venv" / "bin" / "fi-mcp"
                if fi_mcp_bin.is_file() and os.access(fi_mcp_bin, os.X_OK):
                    cmd = [str(fi_mcp_bin), "--socket-path", str(sock_path)]
                    env = dict(os.environ)
                else:
                    cmd = [
                        sys.executable,
                        "-I",
                        "-c",
                        (
                            f"import sys; sys.path.insert(0, {str(REPO_ROOT / 'src')!r}); "
                            "from fedora_intelligence.mcp.cli import main; "
                            f"raise SystemExit(main(['--socket-path', {str(sock_path)!r}]))"
                        ),
                    ]
                    env = dict(os.environ)

                stdin_payload = "\n".join(
                    [
                        json.dumps(_mcp_request(1, "initialize")),
                        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                        json.dumps(_mcp_request(2, "tools/list")),
                        json.dumps(
                            _mcp_request(
                                3,
                                "tools/call",
                                {"name": "fi_get_system_overview", "arguments": {}},
                            )
                        ),
                        json.dumps(
                            _mcp_request(
                                4,
                                "tools/call",
                                {"name": TOOL_INVESTIGATE, "arguments": {"target": "system"}},
                            )
                        ),
                        json.dumps(
                            _mcp_request(
                                5,
                                "tools/call",
                                {
                                    "name": TOOL_INVESTIGATE,
                                    "arguments": {"target": "domain", "domain": "security"},
                                },
                            )
                        ),
                        json.dumps(
                            _mcp_request(
                                6,
                                "tools/call",
                                {
                                    "name": TOOL_INVESTIGATE,
                                    "arguments": {
                                        "target": "incident",
                                        "incident_id": "inc_svc_001",
                                    },
                                },
                            )
                        ),
                        "{malformed-json-line",
                        json.dumps(_mcp_request(7, "ping")),
                    ]
                ) + "\n"

                proc = subprocess.run(
                    cmd,
                    input=stdin_payload,
                    text=True,
                    capture_output=True,
                    cwd="/tmp",
                    env=env,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
                self.assertEqual(proc.stderr, "")
                lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
                # 8 responses (notifications/initialized produces none)
                self.assertEqual(len(lines), 8)
                resps = [json.loads(ln) for ln in lines]
                self.assertEqual(resps[0]["result"]["protocolVersion"], "2024-11-05")
                self.assertEqual(resps[0]["result"]["serverInfo"]["name"], "fi-mcp")
                self.assertEqual(len(resps[1]["result"]["tools"]), 7)
                self.assertFalse(resps[2]["result"]["isError"])
                self.assertFalse(resps[3]["result"]["isError"])
                self.assertFalse(resps[4]["result"]["isError"])
                self.assertFalse(resps[5]["result"]["isError"])
                # Malformed line returns -32700 without corrupting subsequent ping
                self.assertEqual(resps[6]["error"]["code"], -32700)
                self.assertEqual(resps[7]["id"], 7)
                self.assertEqual(resps[7]["result"], {})

                # Verify invalid CLI arguments return nonzero exit with empty stdout
                if fi_mcp_bin.is_file() and os.access(fi_mcp_bin, os.X_OK):
                    bad_cli = subprocess.run(
                        [str(fi_mcp_bin), "--timeout", "99.0"],
                        text=True,
                        capture_output=True,
                        cwd="/tmp",
                        timeout=10,
                        check=False,
                    )
                    self.assertNotEqual(bad_cli.returncode, 0)
                    self.assertEqual(bad_cli.stdout, "")
                    self.assertIn("--timeout", bad_cli.stderr)
            finally:
                http_srv.shutdown()
                http_srv.server_close()
                thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
