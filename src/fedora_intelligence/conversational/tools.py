"""Canonical read-only conversational intelligence tools backed by fi-daemon.

Single source of truth shared by both Hermes Agent's native plugin tool adapter
and the read-only `fi-mcp` adapter — zero duplicate health/collector logic.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fedora_intelligence.conversational.client import (
    ALLOWED_DOMAINS,
    DaemonClientError,
    ReadOnlyDaemonClient,
)
from fedora_intelligence.conversational.redaction import redact_value, sanitize_error_text
from fedora_intelligence.conversational.schemas import (
    TOOL_ACTIVE_INCIDENTS,
    TOOL_COLLECTOR_STATUS,
    TOOL_DOMAIN_HEALTH,
    TOOL_INCIDENT_DETAIL,
    TOOL_OBSERVATIONS,
    TOOL_SYSTEM_OVERVIEW,
    ArgumentValidationError,
    validate_active_incidents_args,
    validate_collector_status_args,
    validate_domain_health_args,
    validate_incident_detail_args,
    validate_observations_args,
    validate_system_overview_args,
)

_EPISTEMIC_NOTES: tuple[str, ...] = (
    "Missing, null, or unavailable values must never be interpreted as zero or healthy.",
    "Permission-limited telemetry (such as audit/AVC or Snapper snapshots) does not confirm "
    "absence of events.",
    "Capability availability and observation freshness are independent dimensions; "
    "stale readings are not current.",
)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _error_envelope(
    tool: str,
    error_code: str,
    message: str,
    *,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "mode": "read_only",
        "tool": tool,
        "error": {
            "code": error_code,
            "message": sanitize_error_text(message) or "Request failed.",
        },
    }
    if details:
        out["error"]["details"] = redact_value(details)
    return out


def _derive_freshness_state(freshness: dict[str, Any] | None) -> str:
    if not isinstance(freshness, dict):
        return "unknown"
    if freshness.get("last_success_at") is None and freshness.get("collected_at") is None:
        return "unavailable"
    if freshness.get("stale") is True:
        return "stale"
    age = freshness.get("age_seconds")
    interval = freshness.get("interval_seconds")
    if (
        isinstance(age, (int, float))
        and isinstance(interval, (int, float))
        and interval > 0
        and age >= interval
    ):
        return "aging"
    return "fresh"


def _format_freshness(freshness: Any) -> dict[str, Any]:
    if not isinstance(freshness, dict):
        return {
            "state": "unknown",
            "stale": None,
            "age_seconds": None,
            "interval_seconds": None,
            "stale_after_seconds": None,
            "last_success_at": None,
            "last_attempt_at": None,
            "last_duration_ms": None,
            "consecutive_failures": None,
            "last_error": None,
        }
    return {
        "state": _derive_freshness_state(freshness),
        "stale": freshness.get("stale"),
        "age_seconds": freshness.get("age_seconds"),
        "interval_seconds": freshness.get("interval_seconds"),
        "stale_after_seconds": freshness.get("stale_after_seconds"),
        "last_success_at": freshness.get("last_success_at"),
        "last_attempt_at": freshness.get("collected_at"),
        "last_duration_ms": freshness.get("last_duration_ms"),
        "consecutive_failures": freshness.get("consecutive_failures"),
        "last_error": sanitize_error_text(freshness.get("last_error")),
    }


def _format_observation(raw: dict[str, Any]) -> dict[str, Any]:
    freshness = raw.get("freshness") if isinstance(raw.get("freshness"), dict) else None
    availability = raw.get("availability", "unknown")
    # Preserve null honestly; never coerce missing/permission_limited to 0.
    raw_val = raw.get("value")
    if availability in {"permission_limited", "unavailable"} and raw_val is None:
        value = None
    else:
        value = redact_value(raw_val)
    return {
        "observation_id": raw.get("observation_id"),
        "domain": raw.get("domain"),
        "feature": raw.get("feature"),
        "observation_type": raw.get("observation_type"),
        "value": value,
        "unit": raw.get("unit"),
        "collected_at": raw.get("collected_at"),
        "source_timestamp": raw.get("source_timestamp"),
        "source_collector": raw.get("source_collector"),
        "availability": availability,
        "availability_reason": sanitize_error_text(raw.get("availability_reason")),
        "freshness": {
            "state": _derive_freshness_state(freshness),
            "stale": freshness.get("stale") if freshness else None,
            "age_seconds": freshness.get("age_seconds") if freshness else None,
            "interval_seconds": freshness.get("interval_seconds") if freshness else None,
            "stale_after_seconds": freshness.get("stale_after_seconds") if freshness else None,
        },
        "confidence": raw.get("confidence", "low"),
        "provenance": sanitize_error_text(raw.get("provenance")),
        "correlation_key": raw.get("correlation_key"),
    }


def _format_incident(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "incident_id": raw.get("incident_id"),
        "rule_id": raw.get("rule_id"),
        "domain": raw.get("domain"),
        "severity": raw.get("severity", "unknown"),
        "status": raw.get("status", "unknown"),
        "title": raw.get("title"),
        "explanation": raw.get("explanation"),
        "first_seen_at": raw.get("first_seen_at"),
        "last_seen_at": raw.get("last_seen_at"),
        "last_evaluated_at": raw.get("last_evaluated_at"),
        "resolved_at": raw.get("resolved_at"),
        "occurrence_count": raw.get("occurrence_count"),
        "healthy_streak": raw.get("healthy_streak"),
        "fingerprint": raw.get("fingerprint"),
        "correlation_key": raw.get("correlation_key"),
        "observation_ids": list(raw.get("observation_ids") or []),
        "confidence": raw.get("confidence", "low"),
        "provenance": sanitize_error_text(raw.get("provenance")),
    }


def _format_journal_policy(probe: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(probe, dict):
        return None
    return {
        "journal_scope": probe.get("journal_scope", "user_only"),
        "system_journal_policy_disabled": probe.get("system_journal_policy_disabled", True),
        "user_journal_readable": probe.get("user_journal_readable"),
        "data_threshold_bytes": probe.get("data_threshold_bytes"),
        "cached": probe.get("cached"),
    }


class ConversationalToolService:
    """Canonical read-only conversational tool dispatcher over `ReadOnlyDaemonClient`."""

    def __init__(self, client: ReadOnlyDaemonClient | None = None) -> None:
        self._client = client if client is not None else ReadOnlyDaemonClient()

    @property
    def client(self) -> ReadOnlyDaemonClient:
        return self._client

    def execute(self, tool_name: str, raw_args: Any = None) -> dict[str, Any]:
        """Validate untrusted input, invoke the canonical tool, and return a structured dict."""
        handlers: dict[str, Callable[[Any], dict[str, Any]]] = {
            TOOL_SYSTEM_OVERVIEW: self.get_system_overview,
            TOOL_DOMAIN_HEALTH: self.get_domain_health,
            TOOL_ACTIVE_INCIDENTS: self.get_active_incidents,
            TOOL_INCIDENT_DETAIL: self.get_incident_detail,
            TOOL_OBSERVATIONS: self.get_observations,
            TOOL_COLLECTOR_STATUS: self.get_collector_status,
        }
        handler = handlers.get(tool_name)
        if handler is None:
            return _error_envelope(tool_name, "unsupported_capability", f"Unknown tool: {tool_name}")
        try:
            return handler(raw_args)
        except ArgumentValidationError as exc:
            return _error_envelope(tool_name, exc.error_code, exc.message)
        except DaemonClientError as exc:
            return _error_envelope(tool_name, exc.error_code, exc.message)

    def get_system_overview(self, raw_args: Any = None) -> dict[str, Any]:
        validate_system_overview_args(raw_args)
        sys_health = self._client.get_json("/v1/health/system")
        cap_fresh = self._client.get_json("/v1/capabilities/freshness")

        overview: dict[str, Any] | None = None
        try:
            overview = self._client.get_json("/v1/overview")
        except DaemonClientError:
            overview = None

        raw_domains = _as_dict(sys_health.get("domains"))
        domains_out: dict[str, Any] = {}
        limitations: list[str] = []

        for dom in sorted(ALLOWED_DOMAINS):
            entry = raw_domains.get(dom)
            if isinstance(entry, dict):
                notes = [str(n) for n in (entry.get("data_quality_notes") or [])]
                domains_out[dom] = {
                    "severity": entry.get("severity", "unknown"),
                    "summary": entry.get("summary"),
                    "stale": entry.get("stale"),
                    "observation_count": entry.get("observation_count"),
                    "confidence": entry.get("confidence", "low"),
                    "evaluated_at": entry.get("evaluated_at"),
                    "data_quality_notes": notes,
                }
                for n in notes:
                    limitations.append(f"{dom}: {sanitize_error_text(n)}")
            else:
                domains_out[dom] = {
                    "severity": "unknown",
                    "summary": "Domain assessment unavailable.",
                    "stale": None,
                    "observation_count": None,
                    "confidence": "low",
                    "evaluated_at": None,
                    "data_quality_notes": ["Domain missing from daemon response."],
                }
                limitations.append(f"{dom}: domain assessment missing from daemon response.")

        collectors = _as_list(cap_fresh.get("collectors"))
        avail_count = 0
        degraded_count = 0
        unavail_count = 0
        stale_collectors: list[str] = []
        unavailable_collectors: list[str] = []

        for item in collectors:
            if not isinstance(item, dict):
                continue
            cname = str(item.get("collector", "unknown"))
            cap = _as_dict(item.get("capability"))
            raw_fresh = item.get("freshness")
            fresh = raw_fresh if isinstance(raw_fresh, dict) else None
            cstatus = cap.get("status", "unknown")
            if cstatus == "available":
                avail_count += 1
            elif cstatus == "degraded":
                degraded_count += 1
            else:
                unavail_count += 1
                unavailable_collectors.append(cname)
            if fresh and fresh.get("stale") is True:
                stale_collectors.append(cname)

        if stale_collectors:
            limitations.append(f"Stale telemetry reported by: {', '.join(stale_collectors)}.")
        if unavailable_collectors:
            limitations.append(f"Unavailable collectors: {', '.join(unavailable_collectors)}.")

        host_out: dict[str, Any] | None = None
        journal_policy: dict[str, Any] | None = None
        if isinstance(overview, dict):
            hm = overview.get("host_metrics")
            if isinstance(hm, dict):
                host_out = {
                    "hostname": hm.get("hostname"),
                    "os_pretty_name": hm.get("os_pretty_name"),
                    "kernel_release": hm.get("kernel_release"),
                    "uptime_seconds": hm.get("uptime_seconds"),
                    "cpu_usage_percent": hm.get("cpu_usage_percent"),
                    "mem_used_percent": hm.get("mem_used_percent"),
                    "mem_total_bytes": hm.get("mem_total_bytes"),
                    "mem_available_bytes": hm.get("mem_available_bytes"),
                }
            journal_policy = _format_journal_policy(overview.get("journal_probe"))

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_SYSTEM_OVERVIEW,
            "overall_severity": sys_health.get("overall_severity", "unknown"),
            "confidence": sys_health.get("confidence", "low"),
            "evaluated_at": sys_health.get("evaluated_at"),
            "summary": sys_health.get("summary"),
            "psi_thresholds_enabled": sys_health.get("psi_thresholds_enabled", False),
            "active_incident_count": sys_health.get("active_incident_count"),
            "domains": domains_out,
            "host": host_out,
            "collector_availability": {
                "total": len(collectors),
                "available": avail_count,
                "degraded": degraded_count,
                "unavailable": unavail_count,
                "unavailable_collectors": unavailable_collectors,
            },
            "freshness": {
                "any_stale": len(stale_collectors) > 0,
                "stale_collectors": stale_collectors,
            },
            "journal_policy": journal_policy,
            "limitations": limitations,
            "guidance": list(_EPISTEMIC_NOTES),
        }

    def get_domain_health(self, raw_args: Any = None) -> dict[str, Any]:
        parsed = validate_domain_health_args(raw_args)
        domain: str = parsed["domain"]
        include_obs: bool = parsed["include_observations"]
        obs_limit: int = parsed["observation_limit"]

        dom_resp = self._client.get_json(f"/v1/health/domains/{domain}")
        assessment = dom_resp.get("assessment") if isinstance(dom_resp.get("assessment"), dict) else None
        if assessment is None:
            raise DaemonClientError("malformed_response", "Domain health response missing 'assessment'.")

        # Fetch collector capability + freshness independently
        cap_entry: dict[str, Any] | None = None
        try:
            cap_fresh = self._client.get_json("/v1/capabilities/freshness")
            for item in cap_fresh.get("collectors") or []:
                if isinstance(item, dict) and item.get("collector") == domain:
                    cap_entry = item
                    break
        except DaemonClientError:
            cap_entry = None

        capability_out: dict[str, Any]
        freshness_out: dict[str, Any]
        limitations: list[str] = [
            sanitize_error_text(str(n)) or str(n) for n in (assessment.get("data_quality_notes") or [])
        ]

        if cap_entry is not None:
            cap = _as_dict(cap_entry.get("capability"))
            capability_out = {
                "status": cap.get("status", "unknown"),
                "reason": sanitize_error_text(cap.get("reason")),
                "available_features": list(cap.get("available_features") or []),
                "unavailable_features": list(cap.get("unavailable_features") or []),
                "missing_permissions": list(cap.get("missing_permissions") or []),
                "last_checked_at": cap.get("last_checked_at"),
            }
            freshness_out = _format_freshness(cap_entry.get("freshness"))
            if capability_out["status"] != "available":
                limitations.append(
                    f"Collector '{domain}' capability status is {capability_out['status']}."
                )
            if freshness_out["stale"] is True:
                limitations.append(f"Collector '{domain}' observations are currently stale.")
        else:
            capability_out = {
                "status": "unknown",
                "reason": "Collector capability entry not present.",
                "available_features": [],
                "unavailable_features": [],
                "missing_permissions": [],
                "last_checked_at": None,
            }
            freshness_out = _format_freshness(None)

        findings_out: list[dict[str, Any]] = []
        for f in assessment.get("findings") or []:
            if not isinstance(f, dict):
                continue
            findings_out.append(
                {
                    "rule_id": f.get("rule_id"),
                    "severity": f.get("severity", "unknown"),
                    "is_incident_candidate": bool(f.get("is_incident_candidate", False)),
                    "title": f.get("title"),
                    "explanation": f.get("explanation"),
                    "confidence": f.get("confidence", "low"),
                    "provenance": sanitize_error_text(f.get("provenance")),
                    "observation_ids": list(f.get("observation_ids") or []),
                    "evidence": redact_value(f.get("evidence") or {}),
                }
            )

        observations_out: list[dict[str, Any]] = []
        if include_obs:
            obs_resp = self._client.get_json(
                "/v1/observations",
                query={"domain": domain, "limit": obs_limit},
            )
            for item in (obs_resp.get("items") or [])[:obs_limit]:
                if isinstance(item, dict):
                    observations_out.append(_format_observation(item))

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_DOMAIN_HEALTH,
            "domain": domain,
            "severity": assessment.get("severity", "unknown"),
            "summary": assessment.get("summary"),
            "evaluated_at": assessment.get("evaluated_at"),
            "confidence": assessment.get("confidence", "low"),
            "stale": assessment.get("stale"),
            "observation_count": assessment.get("observation_count"),
            "findings": findings_out,
            "capability": capability_out,
            "freshness": freshness_out,
            "observations": observations_out,
            "limitations": limitations,
            "guidance": list(_EPISTEMIC_NOTES),
        }

    def get_active_incidents(self, raw_args: Any = None) -> dict[str, Any]:
        parsed = validate_active_incidents_args(raw_args)
        query: dict[str, Any] = {"limit": parsed["limit"]}
        if parsed["domain"] is not None:
            query["domain"] = parsed["domain"]
        if parsed["severity"] is not None:
            query["severity"] = parsed["severity"]

        resp = self._client.get_json("/v1/incidents", query=query)
        raw_items = _as_list(resp.get("items"))
        items = [_format_incident(i) for i in raw_items[: parsed["limit"]] if isinstance(i, dict)]

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_ACTIVE_INCIDENTS,
            "generated_at": resp.get("generated_at"),
            "count": resp.get("count", len(items)),
            "returned": len(items),
            "limit": parsed["limit"],
            "filters_applied": {
                "domain": parsed["domain"],
                "severity": parsed["severity"],
            },
            "items": items,
            "note": (
                "No active incidents matched the current filter. Informational findings and "
                "permission-limited visibility gaps are tracked separately from incidents."
                if not items
                else "Lifecycle state is managed solely by fi-daemon; read-only tools cannot "
                "acknowledge or resolve incidents."
            ),
        }

    def get_incident_detail(self, raw_args: Any = None) -> dict[str, Any]:
        parsed = validate_incident_detail_args(raw_args)
        incident_id: str = parsed["incident_id"]
        resp = self._client.get_json(f"/v1/incidents/{incident_id}")
        raw_inc = resp.get("incident")
        if not isinstance(raw_inc, dict):
            raise DaemonClientError("malformed_response", "Incident detail response missing 'incident'.")
        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_INCIDENT_DETAIL,
            "generated_at": resp.get("generated_at"),
            "incident": _format_incident(raw_inc),
        }

    def get_observations(self, raw_args: Any = None) -> dict[str, Any]:
        parsed = validate_observations_args(raw_args)
        # Request bounded superset when client-side filtering by observation_type or availability.
        needs_client_filter = parsed["observation_type"] is not None or parsed["availability"] is not None
        fetch_limit = min(500, parsed["limit"] * 4) if needs_client_filter else parsed["limit"]

        query: dict[str, Any] = {"limit": fetch_limit}
        if parsed["domain"] is not None:
            query["domain"] = parsed["domain"]
        if parsed["feature"] is not None:
            query["feature"] = parsed["feature"]

        resp = self._client.get_json("/v1/observations", query=query)
        raw_items = _as_list(resp.get("items"))

        matched: list[dict[str, Any]] = []
        for raw in raw_items:
            if not isinstance(raw, dict):
                continue
            if (
                parsed["observation_type"] is not None
                and raw.get("observation_type") != parsed["observation_type"]
            ):
                continue
            if parsed["availability"] is not None and raw.get("availability") != parsed["availability"]:
                continue
            matched.append(_format_observation(raw))
            if len(matched) >= parsed["limit"]:
                break

        perm_limited = sum(1 for o in matched if o["availability"] == "permission_limited")
        stale_count = sum(1 for o in matched if o["freshness"]["stale"] is True)
        limitations: list[str] = []
        if perm_limited > 0:
            limitations.append(
                f"{perm_limited} observation(s) are permission_limited; "
                "null values are unavailable, not zero."
            )
        if stale_count > 0:
            limitations.append(f"{stale_count} observation(s) are currently stale.")

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_OBSERVATIONS,
            "generated_at": resp.get("generated_at"),
            "returned": len(matched),
            "limit": parsed["limit"],
            "filters_applied": {
                "domain": parsed["domain"],
                "feature": parsed["feature"],
                "observation_type": parsed["observation_type"],
                "availability": parsed["availability"],
            },
            "items": matched,
            "empty_reason": "No observations matched the requested filters." if not matched else None,
            "limitations": limitations,
            "schema_note": (
                "Normalized observations do not carry a severity field; use fi_get_domain_health "
                "or fi_get_active_incidents for deterministic severity evaluations."
            ),
            "guidance": list(_EPISTEMIC_NOTES),
        }

    def get_collector_status(self, raw_args: Any = None) -> dict[str, Any]:
        parsed = validate_collector_status_args(raw_args)
        cap_fresh = self._client.get_json("/v1/capabilities/freshness")
        raw_collectors = _as_list(cap_fresh.get("collectors"))

        journal_policy: dict[str, Any] | None = None
        try:
            jp = self._client.get_json("/v1/probes/journal")
            journal_policy = _format_journal_policy(jp.get("probe"))
        except DaemonClientError:
            journal_policy = None

        formatted: list[dict[str, Any]] = []
        for item in raw_collectors:
            if not isinstance(item, dict):
                continue
            cname = str(item.get("collector", "unknown"))
            cap = _as_dict(item.get("capability"))
            fresh = _format_freshness(item.get("freshness"))
            domain = cname if cname in ALLOWED_DOMAINS else None
            avail_block = {
                "status": cap.get("status", "unknown"),
                "reason": sanitize_error_text(cap.get("reason")),
                "available_features": list(cap.get("available_features") or []),
                "unavailable_features": list(cap.get("unavailable_features") or []),
                "missing_permissions": list(cap.get("missing_permissions") or []),
                "last_checked_at": cap.get("last_checked_at"),
            }
            formatted.append(
                {
                    "collector": cname,
                    "domain": domain,
                    "availability": avail_block,
                    "freshness": fresh,
                }
            )

        if parsed["collector"] is not None:
            target = parsed["collector"]
            filtered = [c for c in formatted if c["collector"] == target]
            if not filtered:
                return _error_envelope(
                    TOOL_COLLECTOR_STATUS,
                    "unsupported_capability",
                    f"Collector '{target}' is not reported by fi-daemon.",
                    details={"known_collectors": [c["collector"] for c in formatted]},
                )
            formatted = filtered

        if parsed["only_issues"]:
            formatted = [
                c
                for c in formatted
                if c["availability"]["status"] != "available"
                or c["freshness"]["stale"] is True
                or (c["freshness"]["consecutive_failures"] or 0) > 0
                or len(c["availability"]["unavailable_features"]) > 0
            ]

        total = len(raw_collectors)
        available = sum(
            1
            for r in raw_collectors
            if isinstance(r, dict) and _as_dict(r.get("capability")).get("status") == "available"
        )
        degraded = sum(
            1
            for r in raw_collectors
            if isinstance(r, dict) and _as_dict(r.get("capability")).get("status") == "degraded"
        )
        unavailable = sum(
            1
            for r in raw_collectors
            if isinstance(r, dict) and _as_dict(r.get("capability")).get("status") == "unavailable"
        )
        stale = sum(
            1
            for r in raw_collectors
            if isinstance(r, dict) and _as_dict(r.get("freshness")).get("stale") is True
        )
        failing = sum(
            1
            for r in raw_collectors
            if isinstance(r, dict)
            and (_as_dict(r.get("freshness")).get("consecutive_failures") or 0) > 0
        )

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_COLLECTOR_STATUS,
            "generated_at": cap_fresh.get("generated_at"),
            "summary": {
                "total_known_collectors": total,
                "available": available,
                "degraded": degraded,
                "unavailable": unavailable,
                "stale": stale,
                "with_consecutive_failures": failing,
                "returned": len(formatted),
            },
            "journal_policy": journal_policy,
            "collectors": formatted,
            "guidance": list(_EPISTEMIC_NOTES),
        }
