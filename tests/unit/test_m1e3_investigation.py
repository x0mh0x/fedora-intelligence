"""Comprehensive M1-E3 tests for isolated `fi_investigate` contextual investigation workflow.

Runs cleanly in both `.venv` (Python 3.15) and Hermes isolated runtime (Python 3.14 `-I`)
using stdlib `unittest` only.
"""

from __future__ import annotations

import ast
import http.server
import json
import socket
import socketserver
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from fedora_intelligence.conversational import (
    ALL_TOOL_NAMES,
    ALLOWED_DOMAINS,
    ConversationalToolService,
    DaemonClientError,
    ReadOnlyDaemonClient,
)
from fedora_intelligence.conversational.m1e3 import (
    ALLOWED_TARGETS,
    INVESTIGATE_TOOL_SCHEMA,
    TOOL_INVESTIGATE,
    InvestigationService,
    build_m1e3_mcp_tool_definition,
    register_m1e3_hermes_tool,
    validate_investigate_args,
)
from fedora_intelligence.mcp import FedoraIntelligenceMcpServer

REPO_ROOT = Path(__file__).resolve().parents[2]
M1E3_DIR = REPO_ROOT / "src" / "fedora_intelligence" / "conversational" / "m1e3"

_REMEDIATION_TOKENS = (
    "systemctl restart",
    "systemctl stop",
    "systemctl start",
    "sudo ",
    "dnf ",
    "pkexec",
    "rm -rf",
    "chmod ",
    "chown ",
    "kill -9",
)

_EXPECTED_SECTIONS = (
    "investigation",
    "summary",
    "findings",
    "incidents",
    "observations",
    "collectors",
    "limitations",
    "suggested_follow_up",
)


def _sample_fixtures() -> dict[str, Any]:
    """Deterministic multi-domain fixture set covering healthy, attention, warning, stale, and secrets."""
    now = "2026-12-09T20:30:00Z"
    domains = {
        "hardware": {
            "severity": "healthy",
            "summary": "hardware health is healthy",
            "stale": False,
            "observation_count": 2,
            "confidence": "high",
            "evaluated_at": now,
            "data_quality_notes": ["Fan idle at 0 RPM under automatic thermal control (normal)"],
            "findings": [],
        },
        "power": {
            "severity": "attention",
            "summary": "power health is attention: battery capacity degraded to 60.2%",
            "stale": False,
            "observation_count": 2,
            "confidence": "high",
            "evaluated_at": now,
            "data_quality_notes": [],
            "findings": [
                {
                    "rule_id": "power.battery.wear_attention",
                    "severity": "attention",
                    "is_incident_candidate": False,
                    "title": "Battery wear below 70% design capacity",
                    "explanation": "Full charge energy is 60.2% of design capacity.",
                    "confidence": "high",
                    "provenance": "org.freedesktop.UPower",
                    "observation_ids": ["obs_power_wear"],
                    "evidence": {"capacity_percent": 60.2, "api_key": "SHOULD_BE_REDACTED"},
                }
            ],
        },
        "storage": {
            "severity": "healthy",
            "summary": "storage health is healthy",
            "stale": True,
            "observation_count": 2,
            "confidence": "medium",
            "evaluated_at": now,
            "data_quality_notes": ["Snapper snapshots permission-limited"],
            "findings": [],
        },
        "network": {
            "severity": "attention",
            "summary": "network health is attention: unidentified listener",
            "stale": False,
            "observation_count": 2,
            "confidence": "high",
            "evaluated_at": now,
            "data_quality_notes": ["Process attribution for tcp:443 is permission-limited (other UID)"],
            "findings": [
                {
                    "rule_id": "network.listener.unidentified_wildcard",
                    "severity": "attention",
                    "is_incident_candidate": True,
                    "title": "Unidentified wildcard listener on udp6:42328",
                    "explanation": "Unidentified process binds :::42328.",
                    "confidence": "high",
                    "provenance": "/proc/net + FirewallD",
                    "observation_ids": ["obs_net_listener"],
                    "evidence": {"port": 42328, "wifi_psk": "SUPER_SECRET_PSK"},
                }
            ],
        },
        "security": {
            "severity": "healthy",
            "summary": "security health is healthy",
            "stale": False,
            "observation_count": 2,
            "confidence": "medium",
            "evaluated_at": now,
            "data_quality_notes": ["AVC visibility permission-limited"],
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
                    "observation_ids": ["obs_svc_failed", "obs_svc_archived"],
                    "evidence": {"unit": "xdg-document-portal.service"},
                },
                {
                    "rule_id": "services.other.info",
                    "severity": "info",
                    "is_incident_candidate": False,
                    "title": "Unrelated informational service note",
                    "explanation": "Informational context only.",
                    "confidence": "medium",
                    "provenance": "org.freedesktop.systemd1 (user)",
                    "observation_ids": ["obs_svc_context"],
                    "evidence": {},
                },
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
                "age_seconds": 900.0 if dom == "storage" else 10.0,
                "interval_seconds": 300.0 if dom == "storage" else 30.0,
                "stale_after_seconds": 600.0 if dom == "storage" else 90.0,
                "last_success_at": now,
                "collected_at": now,
                "last_duration_ms": 25.0,
                "consecutive_failures": 2 if dom == "storage" else 0,
                "last_error": "Traceback\nFile \"/home/husain/secret.py\"\nTimeout token=abc"
                if dom == "storage"
                else None,
            },
        }
        for dom in sorted(ALLOWED_DOMAINS)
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
            "explanation": "Unit xdg-document-portal.service is in failed state.",
            "first_seen_at": "2026-12-09T18:04:30Z",
            "last_seen_at": now,
            "last_evaluated_at": now,
            "resolved_at": None,
            "occurrence_count": 42,
            "healthy_streak": 0,
            "fingerprint": "fp_svc_001",
            "correlation_key": "service:xdg-document-portal.service",
            "observation_ids": ["obs_svc_failed", "obs_svc_archived", "obs_svc_pruned"],
            "confidence": "high",
            "provenance": "org.freedesktop.systemd1 (user)",
        },
        {
            "incident_id": "inc_net_002",
            "rule_id": "network.listener.unidentified_wildcard",
            "domain": "network",
            "severity": "attention",
            "status": "active",
            "title": "Unidentified wildcard listener on udp6:42328",
            "explanation": "An unidentified process binds :::42328.",
            "first_seen_at": "2026-12-09T16:08:15Z",
            "last_seen_at": now,
            "last_evaluated_at": now,
            "resolved_at": None,
            "occurrence_count": 100,
            "healthy_streak": 0,
            "fingerprint": "fp_net_002",
            "correlation_key": "listener:udp6:42328",
            "observation_ids": [],
            "confidence": "high",
            "provenance": "/proc/net + FirewallD",
        },
    ]

    observations = [
        {
            "observation_id": "obs_svc_failed",
            "domain": "services",
            "feature": "user_unit_state",
            "observation_type": "state",
            "availability": "available",
            "availability_reason": None,
            "value": {"unit": "xdg-document-portal.service", "pid": None, "secret_token": "tok123"},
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
            "observation_id": "obs_svc_context",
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
                "age_seconds": 12.0,
                "interval_seconds": 60.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_storage_snapper",
            "domain": "storage",
            "feature": "snapper_snapshots",
            "observation_type": "state",
            "availability": "permission_limited",
            "availability_reason": "Snapper D-Bus requires elevated authorization",
            "value": None,
            "unit": None,
            "provenance": "org.opensuse.Snapper",
            "freshness": {
                "stale": True,
                "age_seconds": 900.0,
                "interval_seconds": 300.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_hw_fan",
            "domain": "hardware",
            "feature": "fan_speed",
            "observation_type": "metric",
            "availability": "available",
            "availability_reason": None,
            "value": 0,
            "unit": "RPM",
            "provenance": "hwmon/thinkpad",
            "freshness": {
                "stale": False,
                "age_seconds": 4.0,
                "interval_seconds": 15.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_power_wear",
            "domain": "power",
            "feature": "battery_health",
            "observation_type": "metric",
            "availability": "available",
            "availability_reason": None,
            "value": {"capacity_percent": 60.2, "charge_percent": 78, "state": "pending-charge"},
            "unit": "percent",
            "provenance": "org.freedesktop.UPower",
            "freshness": {
                "stale": False,
                "age_seconds": 10.0,
                "interval_seconds": 30.0,
                "last_success_at": now,
            },
        },
        {
            "observation_id": "obs_net_listener",
            "domain": "network",
            "feature": "listening_sockets",
            "observation_type": "state",
            "availability": "available",
            "availability_reason": None,
            "value": {"port": 42328, "password": "NEVER_EXPOSE"},
            "unit": None,
            "provenance": "/proc/net",
            "freshness": {
                "stale": False,
                "age_seconds": 10.0,
                "interval_seconds": 30.0,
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
                "age_seconds": 60.0,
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
    """In-memory mock of `ReadOnlyDaemonClient` supporting fault injection per route."""

    def __init__(
        self,
        fixtures: dict[str, Any] | None = None,
        *,
        faults: dict[str, DaemonClientError] | None = None,
        overrides: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        super().__init__()
        self._fx = fixtures if fixtures is not None else _sample_fixtures()
        self._faults = faults or {}
        self._overrides = overrides or {}
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    def get_json(self, path: str, query: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((path, query))
        if path in self._faults:
            raise self._faults[path]
        if path in self._overrides:
            return self._overrides[path]

        now = self._fx["now"]
        if path == "/v1/health/system":
            return {
                "overall_severity": "warning",
                "confidence": "high",
                "evaluated_at": now,
                "summary": "System health is warning (power=attention, network=attention, services=warning)",
                "psi_thresholds_enabled": False,
                "active_incident_count": len(self._fx["incidents"]),
                "domains": {
                    dom: {k: v for k, v in data.items() if k != "findings"}
                    for dom, data in self._fx["domains"].items()
                },
            }
        if path == "/v1/overview":
            return {
                "host_metrics": {
                    "hostname": "thinkpad-x1",
                    "os_pretty_name": "Fedora Linux 45",
                    "kernel_release": "6.19.0",
                    "uptime_seconds": 12345,
                    "cpu_usage_percent": 14.5,
                    "mem_used_percent": 42.0,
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
            if query and query.get("severity"):
                items = [i for i in items if i["severity"] == query["severity"]]
            limit = int((query or {}).get("limit", 25))
            return {"generated_at": now, "count": len(items), "items": items[:limit]}
        if path.startswith("/v1/incidents/"):
            iid = path[len("/v1/incidents/") :]
            for inc in self._fx["incidents"]:
                if inc["incident_id"] == iid:
                    return {"generated_at": now, "incident": inc}
            raise DaemonClientError("not_found", f"Incident '{iid}' was not found.", 404)
        if path == "/v1/observations":
            items = list(self._fx["observations"])
            if query and query.get("domain"):
                items = [o for o in items if o["domain"] == query["domain"]]
            if query and query.get("feature"):
                items = [o for o in items if o["feature"] == query["feature"]]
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


class TestM1E3Functional(unittest.TestCase):
    def _assert_no_remediation_commands(self, follow_ups: list[str]) -> None:
        joined = " ".join(follow_ups).lower()
        for token in _REMEDIATION_TOKENS:
            self.assertNotIn(token, joined, f"Remediation command '{token}' found in follow-ups")

    def test_system_investigation_returns_all_sections_and_findings(self) -> None:
        client = _FakeDaemonClient()
        svc = InvestigationService(client=client)
        res = svc.investigate({"target": "system", "observation_limit": 10, "incident_limit": 10})

        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "read_only")
        self.assertEqual(res["tool"], TOOL_INVESTIGATE)
        for sec in _EXPECTED_SECTIONS:
            self.assertIn(sec, res)

        self.assertEqual(res["investigation"]["target"], "system")
        self.assertIsNone(res["investigation"]["target_id"])
        self.assertEqual(res["investigation"]["status"], "complete")
        self.assertEqual(res["summary"]["overall_severity"], "warning")
        self.assertEqual(res["summary"]["confidence"], "high")
        self.assertIsInstance(res["summary"]["confidence"], str)  # never numeric score
        self.assertTrue(res["summary"]["source_references"])

        # Confirmed backend findings assembled from non-healthy domains, with secrets redacted
        self.assertGreaterEqual(len(res["findings"]), 3)
        for f in res["findings"]:
            self.assertEqual(f["evidence_kind"], "confirmed_finding")
            self.assertTrue(f["source_reference"].startswith("GET /v1/health/domains/"))
        serialized = json.dumps(res)
        self.assertNotIn("SHOULD_BE_REDACTED", serialized)
        self.assertNotIn("SUPER_SECRET_PSK", serialized)
        self.assertNotIn("NEVER_EXPOSE", serialized)
        self.assertNotIn("tok123", serialized)

        # Journal restriction and stale/permission-limited evidence surfaced explicitly
        lim = res["limitations"]
        self.assertTrue(any("FI_JOURNAL_SCOPE=user_only" in x for x in lim["journal_restrictions"]))
        self.assertTrue(
            any("permission_limited" in x or "CAP_AUDIT_READ" in x for x in lim["permission_limited"])
        )
        self.assertTrue(any("stale" in x.lower() for x in lim["stale_data"]))
        self._assert_no_remediation_commands(res["suggested_follow_up"])

    def test_domain_investigation_all_six_domains_and_epistemic_integrity(self) -> None:
        client = _FakeDaemonClient()
        svc = InvestigationService(client=client)

        for dom in sorted(ALLOWED_DOMAINS):
            res = svc.investigate({"target": "domain", "domain": dom, "observation_limit": 5})
            self.assertTrue(res["ok"], f"Domain '{dom}' failed: {res}")
            for sec in _EXPECTED_SECTIONS:
                self.assertIn(sec, res)
            self.assertEqual(res["investigation"]["target"], "domain")
            self.assertEqual(res["investigation"]["target_id"], dom)
            self.assertEqual(res["investigation"]["status"], "complete")
            self._assert_no_remediation_commands(res["suggested_follow_up"])

        # Security: permission_limited null remains None (never 0) + healthy uncertainty note
        sec_res = svc.investigate({"target": "domain", "domain": "security"})
        avc = next(o for o in sec_res["observations"] if o["feature"] == "audit_avc_visibility")
        self.assertEqual(avc["availability"], "permission_limited")
        self.assertIsNone(avc["value"])
        self.assertTrue(
            any("unseen issues" in u or "permission-limited" in u for u in sec_res["summary"]["uncertainty"])
        )

        # Storage: stale data & consecutive failures preserved and collector error scrubbed
        st_res = svc.investigate({"target": "domain", "domain": "storage"})
        self.assertTrue(st_res["limitations"]["stale_data"])
        col_item = st_res["collectors"]["items"][0]
        self.assertEqual(col_item["freshness"]["consecutive_failures"], 2)
        self.assertTrue(col_item["freshness"]["stale"])
        self.assertNotIn("/home/husain", json.dumps(st_res))
        self.assertNotIn("token=abc", json.dumps(st_res))

        # Hardware: real 0 RPM remains 0 (not confused with null)
        hw_res = svc.investigate({"target": "domain", "domain": "hardware"})
        fan = next(o for o in hw_res["observations"] if o["feature"] == "fan_speed")
        self.assertEqual(fan["value"], 0)
        self.assertEqual(fan["availability"], "available")

    def test_incident_investigation_distinguishes_linked_vs_contextual_evidence(self) -> None:
        client = _FakeDaemonClient()
        svc = InvestigationService(client=client)

        res = svc.investigate({"target": "incident", "incident_id": "inc_svc_001", "observation_limit": 10})
        self.assertTrue(res["ok"])
        self.assertEqual(res["investigation"]["target"], "incident")
        self.assertEqual(res["investigation"]["target_id"], "inc_svc_001")
        self.assertEqual(res["investigation"]["status"], "complete")
        self.assertEqual(res["incidents"][0]["correlation_key"], "service:xdg-document-portal.service")

        # Linked observations include both recent (obs_svc_failed) and direct-fetched (obs_svc_archived)
        by_id = {o["observation_id"]: o for o in res["observations"]}
        self.assertEqual(by_id["obs_svc_failed"]["evidence_kind"], "linked_observation")
        self.assertEqual(by_id["obs_svc_failed"]["relationship"], "explicitly_linked_by_backend")
        self.assertEqual(by_id["obs_svc_archived"]["evidence_kind"], "linked_observation")
        self.assertEqual(
            by_id["obs_svc_archived"]["source_reference"],
            "GET /v1/observations/obs_svc_archived",
        )

        # Unlinked domain observation must be explicitly marked contextual, NOT confirmed cause
        self.assertEqual(by_id["obs_svc_context"]["evidence_kind"], "contextual_observation")
        self.assertEqual(
            by_id["obs_svc_context"]["relationship"],
            "contextual_domain_evidence_not_confirmed_cause",
        )

        # Missing pruned observation (obs_svc_pruned) reported in missing_relationships
        missing_rels = res["limitations"]["missing_relationships"]
        self.assertTrue(any("1 of 3" in m for m in missing_rels))
        self.assertTrue(any("contextual evidence" in m for m in missing_rels))

        # Findings distinguish matching rule vs contextual domain finding
        by_rule = {f["rule_id"]: f for f in res["findings"]}
        self.assertEqual(by_rule["services.user.unit_failed"]["relationship"], "matching_backend_finding")
        self.assertEqual(
            by_rule["services.other.info"]["relationship"],
            "contextual_domain_finding_not_confirmed_cause",
        )
        self._assert_no_remediation_commands(res["suggested_follow_up"])

    def test_incident_without_linked_observation_ids_never_fabricates_causation(self) -> None:
        client = _FakeDaemonClient()
        svc = InvestigationService(client=client)
        res = svc.investigate({"target": "incident", "incident_id": "inc_net_002"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["summary"]["linked_observation_count"], 0)
        for obs in res["observations"]:
            self.assertEqual(obs["evidence_kind"], "contextual_observation")
            self.assertEqual(obs["relationship"], "contextual_domain_evidence_not_confirmed_cause")
        self.assertTrue(
            any("no explicit observation_ids" in m for m in res["limitations"]["missing_relationships"])
        )

    def test_missing_incident_returns_structured_not_found(self) -> None:
        svc = InvestigationService(client=_FakeDaemonClient())
        res = svc.investigate({"target": "incident", "incident_id": "inc_does_not_exist"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"]["code"], "not_found")
        self.assertEqual(res["investigation"]["status"], "error")


class TestM1E3FaultInjectionAndValidation(unittest.TestCase):
    def test_strict_argument_validation_rejects_invalid_and_mismatched_inputs(self) -> None:
        svc = InvestigationService(client=_FakeDaemonClient())
        invalid_cases = [
            None,
            "system",
            {},
            {"target": "host"},
            {"target": "system", "extra": 1},
            {"target": "system", "domain": "hardware"},
            {"target": "system", "incident_id": "inc_1"},
            {"target": "domain"},
            {"target": "domain", "domain": "kernel_bogus"},
            {"target": "domain", "domain": "hardware", "incident_id": "inc_1"},
            {"target": "incident"},
            {"target": "incident", "incident_id": "../etc/passwd"},
            {"target": "incident", "incident_id": "inc bad spaces"},
            {"target": "incident", "incident_id": "a" * 97},
            {"target": "incident", "incident_id": "inc_1", "domain": "services"},
            {"target": "system", "observation_limit": 0},
            {"target": "system", "observation_limit": 51},
            {"target": "system", "observation_limit": True},
            {"target": "system", "incident_limit": 999},
        ]
        for bad in invalid_cases:
            res = svc.investigate(bad)
            self.assertFalse(res["ok"], f"Expected failure for {bad!r}")
            self.assertIn(res["error"]["code"], {"invalid_arguments", "unsupported_domain"})

        # Valid smoke check
        parsed = validate_investigate_args({"target": "domain", "domain": "power", "observation_limit": 5})
        self.assertEqual(parsed["domain"], "power")
        self.assertEqual(parsed["observation_limit"], 5)

    def test_partial_endpoint_failures_preserve_valid_evidence_with_explicit_limitations(self) -> None:
        # 1. System investigation: /v1/incidents times out, /v1/observations returns malformed_response
        client = _FakeDaemonClient(
            faults={
                "/v1/incidents": DaemonClientError("timeout", "Timed out querying incidents.", 504),
                "/v1/observations": DaemonClientError("malformed_response", "Oversized payload.", 502),
            }
        )
        svc = InvestigationService(client=client)
        res = svc.investigate({"target": "system"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["investigation"]["status"], "partial")
        self.assertEqual(res["summary"]["overall_severity"], "warning")
        self.assertGreaterEqual(len(res["findings"]), 1)
        self.assertEqual(len(res["limitations"]["partial_evidence_errors"]), 2)
        self.assertIn("GET /v1/incidents", res["investigation"]["sources_failed"])
        self.assertIn("GET /v1/observations", res["investigation"]["sources_failed"])

        # 2. Domain investigation where /v1/observations fails but /v1/health/domains/services succeeds
        dom_client = _FakeDaemonClient(
            faults={
                "/v1/observations": DaemonClientError("timeout", "Observation query timed out.", 504),
            }
        )
        dom_res = InvestigationService(client=dom_client).investigate(
            {"target": "domain", "domain": "services"}
        )
        self.assertTrue(dom_res["ok"])
        self.assertEqual(dom_res["investigation"]["status"], "partial")
        self.assertEqual(dom_res["summary"]["overall_severity"], "warning")
        self.assertGreaterEqual(len(dom_res["findings"]), 1)
        self.assertEqual(dom_res["observations"], [])
        self.assertEqual(dom_res["limitations"]["partial_evidence_errors"][0]["error_code"], "timeout")

        # 3. Incident investigation: domain health & collectors fail; lifecycle still preserved
        inc_client = _FakeDaemonClient(
            faults={
                "/v1/health/domains/services": DaemonClientError(
                    "daemon_offline", "Temporarily unreachable", 503
                ),
                "/v1/capabilities/freshness": DaemonClientError("malformed_response", "Bad JSON", 502),
            }
        )
        inc_res = InvestigationService(client=inc_client).investigate(
            {"target": "incident", "incident_id": "inc_svc_001"}
        )
        self.assertTrue(inc_res["ok"])
        self.assertEqual(inc_res["investigation"]["status"], "partial")
        self.assertEqual(inc_res["incidents"][0]["incident_id"], "inc_svc_001")
        self.assertEqual(len(inc_res["limitations"]["partial_evidence_errors"]), 2)

    def test_missing_endpoint_payload_fields_and_permission_limited_socket(self) -> None:
        # Missing 'assessment' key in domain health response
        bad_dom = _FakeDaemonClient(overrides={"/v1/health/domains/hardware": {"unexpected": True}})
        res_bad = InvestigationService(client=bad_dom).investigate({"target": "domain", "domain": "hardware"})
        self.assertFalse(res_bad["ok"])
        self.assertEqual(res_bad["error"]["code"], "malformed_response")

        # Permission-limited daemon socket error
        perm_client = _FakeDaemonClient(
            faults={
                "/v1/health/system": DaemonClientError(
                    "permission_limited", "Socket permission denied.", 403
                )
            }
        )
        res_perm = InvestigationService(client=perm_client).investigate({"target": "system"})
        self.assertFalse(res_perm["ok"])
        self.assertEqual(res_perm["error"]["code"], "permission_limited")

    def test_real_unix_socket_offline_timeout_malformed_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fi-m1e3-sock-") as tmp:
            # 1. Offline socket
            missing_sock = Path(tmp) / "missing.sock"
            offline_svc = InvestigationService(client=ReadOnlyDaemonClient(socket_path=missing_sock))
            r_off = offline_svc.investigate({"target": "system"})
            self.assertFalse(r_off["ok"])
            self.assertEqual(r_off["error"]["code"], "daemon_offline")

            # 2. Live AF_UNIX fault server for malformed JSON, timeout, and oversized response
            sock_path = Path(tmp) / "fault.sock"
            mode = {"kind": "malformed"}

            class FaultHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    kind = mode["kind"]
                    if kind == "timeout":
                        time.sleep(0.55)
                        return
                    body = (
                        b"{not-valid-json"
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

            server = _UnixHTTPServer(str(sock_path), FaultHandler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = ReadOnlyDaemonClient(
                    socket_path=sock_path,
                    timeout_seconds=0.25,
                    max_response_bytes=4096,
                )
                svc = InvestigationService(client=client)

                mode["kind"] = "malformed"
                r_mal = svc.investigate({"target": "domain", "domain": "hardware"})
                self.assertFalse(r_mal["ok"])
                self.assertEqual(r_mal["error"]["code"], "malformed_response")

                mode["kind"] = "oversized"
                r_big = svc.investigate({"target": "domain", "domain": "hardware"})
                self.assertFalse(r_big["ok"])
                self.assertEqual(r_big["error"]["code"], "malformed_response")
                self.assertIn("payload size", r_big["error"]["message"].lower())

                mode["kind"] = "timeout"
                r_to = svc.investigate({"target": "domain", "domain": "hardware"})
                self.assertFalse(r_to["ok"])
                self.assertEqual(r_to["error"]["code"], "timeout")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


class TestM1E3SecurityIsolationAndSchema(unittest.TestCase):
    def test_schema_contract_and_isolated_adapters(self) -> None:
        self.assertEqual(INVESTIGATE_TOOL_SCHEMA["name"], TOOL_INVESTIGATE)
        self.assertEqual(ALLOWED_TARGETS, frozenset({"system", "domain", "incident"}))
        params = INVESTIGATE_TOOL_SCHEMA["parameters"]
        self.assertIs(params["additionalProperties"], False)
        self.assertEqual(params["required"], ["target"])

        # Isolated Hermes adapter registers with override=False
        calls: list[dict[str, Any]] = []

        class FakeCtx:
            def register_tool(self, **kwargs: Any) -> None:
                calls.append(kwargs)

        svc = InvestigationService(client=_FakeDaemonClient())
        reg_name = register_m1e3_hermes_tool(FakeCtx(), service=svc)
        self.assertEqual(reg_name, TOOL_INVESTIGATE)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["toolset"], "fedora_intelligence")
        self.assertIs(calls[0]["override"], False)
        self.assertIs(calls[0]["is_async"], False)
        payload = json.loads(calls[0]["handler"]({"target": "system"}))
        self.assertTrue(payload["ok"])

        # Isolated MCP definition is strictly read-only
        mcp_def = build_m1e3_mcp_tool_definition()
        self.assertEqual(mcp_def["name"], TOOL_INVESTIGATE)
        self.assertTrue(mcp_def["annotations"]["readOnlyHint"])
        self.assertFalse(mcp_def["annotations"]["destructiveHint"])

    def test_m1e1_remains_six_tools_while_mcp_and_live_plugin_expose_seven_tools(self) -> None:
        # M1-E1 canonical conversational toolset remains strictly 6 tools
        self.assertEqual(len(ALL_TOOL_NAMES), 6)
        self.assertNotIn(TOOL_INVESTIGATE, ALL_TOOL_NAMES)

        # Post-M1-E5.2 canonical fi-mcp exposes exact 7 tools with fi_investigate once
        mcp_srv = FedoraIntelligenceMcpServer(ConversationalToolService(_FakeDaemonClient()))
        mcp_tools = [t["name"] for t in mcp_srv.list_tools()]
        self.assertEqual(len(mcp_tools), 7)
        self.assertEqual(mcp_tools.count(TOOL_INVESTIGATE), 1)
        self.assertEqual(mcp_tools, [*ALL_TOOL_NAMES, TOOL_INVESTIGATE])

        # Post-M1-E4 live manifest declares exactly 7 tools with fi_investigate once
        plugin_yaml_lines = (
            (REPO_ROOT / "hermes-plugin" / "plugin.yaml").read_text(encoding="utf-8").splitlines()
        )
        declared_tools: list[str] = []
        in_tools = False
        for line in plugin_yaml_lines:
            stripped = line.strip()
            if stripped == "provides_tools:":
                in_tools = True
                continue
            if in_tools:
                if line.startswith((" ", "\t")) and stripped.startswith("- "):
                    declared_tools.append(stripped[2:].strip())
                elif stripped:
                    break
        self.assertEqual(len(declared_tools), 7)
        self.assertEqual(len(set(declared_tools)), 7)
        self.assertEqual(declared_tools.count(TOOL_INVESTIGATE), 1)
        self.assertEqual(declared_tools, [*ALL_TOOL_NAMES, TOOL_INVESTIGATE])

        # Post-M1-E4 live entrypoint registers the M1-E3 adapter exactly once
        plugin_init = (REPO_ROOT / "hermes-plugin" / "__init__.py").read_text(encoding="utf-8")
        tree = ast.parse(plugin_init, filename="hermes-plugin/__init__.py")
        m1e3_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "register_m1e3_hermes_tool"
        ]
        m1e1_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "register_hermes_tools"
        ]
        self.assertEqual(len(m1e1_calls), 1)
        self.assertEqual(len(m1e3_calls), 1)

    def test_static_ast_security_audit_stdlib_only_no_shell_sql_dbus_or_writes(self) -> None:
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
        py_files = sorted(M1E3_DIR.glob("*.py"))
        self.assertEqual(len(py_files), 4)

        for py_file in py_files:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, forbidden_imports, f"Forbidden import {root} in {py_file}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, forbidden_imports, f"Forbidden import {root} in {py_file}")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        self.assertNotIn(node.func.id, forbidden_calls, f"Forbidden call in {py_file}")
                    elif isinstance(node.func, ast.Attribute):
                        self.assertNotIn(node.func.attr, forbidden_calls, f"Forbidden attr call in {py_file}")
            for verb in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"'):
                self.assertNotIn(verb, source, f"Mutating HTTP verb {verb} found in {py_file}")


if __name__ == "__main__":
    _ = socket
    unittest.main()
