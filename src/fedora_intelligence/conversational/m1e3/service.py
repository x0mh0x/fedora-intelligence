"""Isolated M1-E3 contextual investigation service (`fi_investigate`).

Aggregates existing M1-E1 canonical read-only evidence over `ReadOnlyDaemonClient` and
`ConversationalToolService` into a structured, epistemically strict investigation package.
Zero new daemon endpoints, zero direct SQL/D-Bus/shell access, zero writes, stdlib-only.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fedora_intelligence.conversational.client import (
    ALLOWED_DOMAINS,
    SAFE_RESOURCE_ID_RE,
    DaemonClientError,
    ReadOnlyDaemonClient,
)
from fedora_intelligence.conversational.m1e3.schemas import (
    TOOL_INVESTIGATE,
    validate_investigate_args,
)
from fedora_intelligence.conversational.redaction import redact_value, sanitize_error_text
from fedora_intelligence.conversational.schemas import ArgumentValidationError
from fedora_intelligence.conversational.tools import ConversationalToolService

_EPISTEMIC_RULES: tuple[str, ...] = (
    "Null or missing values never mean zero or healthy.",
    "Permission-limited telemetry never proves absence of events.",
    "Historical errors must not automatically be treated as active failures.",
    "Collector availability does not prove the underlying subsystem is healthy.",
    "Domain association between an incident and observations does not prove causation.",
    "Stale observations must not be treated as current facts.",
)

_MAX_FINDINGS = 50
_MAX_COLLECTORS = 32
_MAX_LIMITATIONS_PER_BUCKET = 50
_MAX_DIRECT_LINKED_LOOKUPS = 5
_MAX_FOLLOW_UPS = 6


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _dedupe_bounded(items: list[str], limit: int = _MAX_LIMITATIONS_PER_BUCKET) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in items:
        text = sanitize_error_text(raw)
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= limit:
            break
    return out


def _error_envelope(
    error_code: str,
    message: str,
    *,
    target: str | None = None,
    target_id: str | None = None,
) -> dict[str, Any]:
    return {
        "ok": False,
        "mode": "read_only",
        "tool": TOOL_INVESTIGATE,
        "investigation": {
            "target": target,
            "target_id": target_id,
            "investigated_at": _utc_now_iso(),
            "status": "error",
        },
        "error": {
            "code": error_code,
            "message": sanitize_error_text(message) or "Investigation failed.",
        },
    }


def _extract_error(resp: dict[str, Any]) -> tuple[str, str]:
    err = _as_dict(resp.get("error"))
    code = str(err.get("code") or "upstream_error")
    msg = sanitize_error_text(str(err.get("message") or "Evidence source failed.")) or "Source failed."
    return code, msg


def _format_direct_observation(raw: dict[str, Any]) -> dict[str, Any]:
    fresh = _as_dict(raw.get("freshness"))
    stale = fresh.get("stale")
    if fresh.get("last_success_at") is None and fresh.get("collected_at") is None:
        fresh_state = "unavailable"
    elif stale is True:
        fresh_state = "stale"
    else:
        age = fresh.get("age_seconds")
        interval = fresh.get("interval_seconds")
        if (
            isinstance(age, (int, float))
            and isinstance(interval, (int, float))
            and interval > 0
            and age >= interval
        ):
            fresh_state = "aging"
        else:
            fresh_state = "fresh"
    return {
        "observation_id": raw.get("observation_id"),
        "domain": raw.get("domain"),
        "feature": raw.get("feature"),
        "observation_type": raw.get("observation_type"),
        "availability": raw.get("availability", "unknown"),
        "availability_reason": sanitize_error_text(raw.get("availability_reason")),
        "value": redact_value(raw.get("value")),
        "unit": raw.get("unit"),
        "provenance": sanitize_error_text(raw.get("provenance")),
        "freshness": {
            "state": fresh_state,
            "stale": stale,
            "age_seconds": fresh.get("age_seconds"),
            "interval_seconds": fresh.get("interval_seconds"),
            "stale_after_seconds": fresh.get("stale_after_seconds"),
            "last_success_at": fresh.get("last_success_at"),
            "last_attempt_at": fresh.get("collected_at"),
            "last_duration_ms": fresh.get("last_duration_ms"),
            "consecutive_failures": fresh.get("consecutive_failures"),
            "last_error": sanitize_error_text(fresh.get("last_error")),
        },
    }


def _tag_observation(
    obs: dict[str, Any],
    *,
    evidence_kind: str,
    relationship: str,
    source_reference: str,
) -> dict[str, Any]:
    return {
        "observation_id": obs.get("observation_id"),
        "domain": obs.get("domain"),
        "feature": obs.get("feature"),
        "observation_type": obs.get("observation_type"),
        "evidence_kind": evidence_kind,
        "relationship": relationship,
        "availability": obs.get("availability", "unknown"),
        "availability_reason": sanitize_error_text(obs.get("availability_reason")),
        "value": redact_value(obs.get("value")),
        "unit": obs.get("unit"),
        "freshness": _as_dict(obs.get("freshness")),
        "provenance": sanitize_error_text(obs.get("provenance")),
        "source_reference": source_reference,
    }


def _tag_finding(
    finding: dict[str, Any],
    *,
    domain: str,
    relationship: str,
) -> dict[str, Any]:
    return {
        "evidence_kind": "confirmed_finding",
        "domain": domain,
        "rule_id": finding.get("rule_id"),
        "severity": finding.get("severity"),
        "is_incident_candidate": bool(finding.get("is_incident_candidate", False)),
        "title": finding.get("title"),
        "explanation": finding.get("explanation"),
        "confidence": finding.get("confidence"),
        "provenance": sanitize_error_text(finding.get("provenance")),
        "observation_ids": list(_as_list(finding.get("observation_ids"))),
        "relationship": relationship,
        "source_reference": f"GET /v1/health/domains/{domain}",
        "evidence": redact_value(_as_dict(finding.get("evidence"))),
    }


def _tag_incident(incident: dict[str, Any], *, source_reference: str) -> dict[str, Any]:
    return {
        "incident_id": incident.get("incident_id"),
        "rule_id": incident.get("rule_id"),
        "domain": incident.get("domain"),
        "severity": incident.get("severity"),
        "status": incident.get("status"),
        "title": incident.get("title"),
        "explanation": incident.get("explanation"),
        "first_seen_at": incident.get("first_seen_at"),
        "last_seen_at": incident.get("last_seen_at"),
        "last_evaluated_at": incident.get("last_evaluated_at"),
        "resolved_at": incident.get("resolved_at"),
        "occurrence_count": incident.get("occurrence_count"),
        "healthy_streak": incident.get("healthy_streak"),
        "fingerprint": incident.get("fingerprint"),
        "correlation_key": incident.get("correlation_key"),
        "observation_ids": list(_as_list(incident.get("observation_ids"))),
        "confidence": incident.get("confidence"),
        "provenance": sanitize_error_text(incident.get("provenance")),
        "source_reference": source_reference,
    }


def _collect_limitations(
    *,
    observations: list[dict[str, Any]],
    collectors: list[dict[str, Any]],
    journal_policy: dict[str, Any] | None,
    extra_notes: list[str],
    missing_relationships: list[str],
    partial_errors: list[dict[str, str]],
) -> dict[str, Any]:
    permission_limited: list[str] = []
    unavailable_caps: list[str] = []
    stale_data: list[str] = []
    journal_restrictions: list[str] = []

    for note in extra_notes:
        lower = note.lower()
        if "permission" in lower or "cap_" in lower or "other uid" in lower:
            permission_limited.append(note)
        elif "stale" in lower:
            stale_data.append(note)
        elif "journal" in lower:
            journal_restrictions.append(note)
        elif "unavailable" in lower or "degraded" in lower or "missing" in lower:
            unavailable_caps.append(note)

    for obs in observations:
        feat = f"{obs.get('domain')}.{obs.get('feature')}"
        avail = obs.get("availability")
        reason = obs.get("availability_reason")
        if avail == "permission_limited":
            detail = f" ({reason})" if reason else ""
            permission_limited.append(
                f"Observation '{feat}' is permission_limited{detail}; null value is unknown, not zero."
            )
        elif avail in {"unsupported", "dependency_missing", "temporarily_unavailable", "disabled_by_policy"}:
            detail = f" ({reason})" if reason else ""
            unavailable_caps.append(f"Observation '{feat}' is {avail}{detail}.")
        fresh = _as_dict(obs.get("freshness"))
        if fresh.get("stale") is True:
            stale_data.append(
                f"Observation '{feat}' is stale (age_seconds={fresh.get('age_seconds')})."
            )

    for col in collectors:
        cname = str(col.get("collector") or "unknown")
        avail_block = _as_dict(col.get("availability"))
        cstatus = avail_block.get("status")
        if cstatus not in {None, "available"}:
            reason = avail_block.get("reason")
            suffix = f" ({reason})" if reason else ""
            unavailable_caps.append(f"Collector '{cname}' status is {cstatus}{suffix}.")
        for mp in _as_list(avail_block.get("missing_permissions")):
            permission_limited.append(f"Collector '{cname}' lacks permission: {mp}")
        for uf in _as_list(avail_block.get("unavailable_features")):
            unavailable_caps.append(f"Collector '{cname}' unavailable feature: {uf}")
        fresh = _as_dict(col.get("freshness"))
        if fresh.get("stale") is True:
            stale_data.append(
                f"Collector '{cname}' telemetry is stale (age_seconds={fresh.get('age_seconds')})."
            )
        elif fresh.get("state") == "unavailable":
            stale_data.append(f"Collector '{cname}' has no recorded successful sample timestamp.")
        if (fresh.get("consecutive_failures") or 0) > 0:
            unavailable_caps.append(
                f"Collector '{cname}' has {fresh.get('consecutive_failures')} consecutive failure(s)."
            )

    if isinstance(journal_policy, dict):
        scope = journal_policy.get("journal_scope", "user_only")
        if journal_policy.get("system_journal_policy_disabled") is True or scope == "user_only":
            journal_restrictions.append(
                "System journal probing is disabled by policy (FI_JOURNAL_SCOPE=user_only); "
                "system-wide journal and audit/AVC events are not observable."
            )

    return {
        "permission_limited": _dedupe_bounded(permission_limited),
        "unavailable_capabilities": _dedupe_bounded(unavailable_caps),
        "stale_data": _dedupe_bounded(stale_data),
        "missing_relationships": _dedupe_bounded(missing_relationships),
        "journal_restrictions": _dedupe_bounded(journal_restrictions),
        "partial_evidence_errors": partial_errors[:_MAX_LIMITATIONS_PER_BUCKET],
        "epistemic_rules": list(_EPISTEMIC_RULES),
    }


def _build_uncertainty_notes(
    limitations: dict[str, Any],
    *,
    overall_severity: str | None,
) -> list[str]:
    notes: list[str] = []
    if limitations["partial_evidence_errors"]:
        notes.append(
            f"{len(limitations['partial_evidence_errors'])} supporting evidence source(s) failed "
            "or returned incomplete data; conclusions are based only on available sources."
        )
    if limitations["permission_limited"]:
        notes.append(
            "Some telemetry is permission-limited; unobservable signals cannot confirm absence of issues."
        )
    if limitations["stale_data"]:
        notes.append(
            "One or more observations or collectors are stale and may not reflect current system state."
        )
    if limitations["journal_restrictions"]:
        notes.append(
            "System journal visibility is disabled by policy (user_only); system-scope journal "
            "and AVC denials remain unknown."
        )
    if limitations["missing_relationships"]:
        notes.append(
            "Some backend relationships or linked observations are not fully retrievable; "
            "contextual evidence is labeled separately from confirmed causation."
        )
    if overall_severity == "healthy" and (
        limitations["permission_limited"]
        or limitations["unavailable_capabilities"]
        or limitations["journal_restrictions"]
    ):
        notes.append(
            "Healthy severity reflects only observable signals; unavailable or permission-limited "
            "capabilities prevent ruling out unseen issues."
        )
    if not notes:
        notes.append(
            "All queried read-only evidence sources responded with fresh data; visibility remains "
            "bounded to unprivileged Fedora Intelligence collectors."
        )
    return notes


class InvestigationService:
    """Isolated M1-E3 contextual investigation aggregator over canonical M1-E1 services."""

    def __init__(
        self,
        service: ConversationalToolService | None = None,
        *,
        client: ReadOnlyDaemonClient | None = None,
    ) -> None:
        if service is not None:
            self._service = service
            self._client = service.client
        else:
            resolved_client = client if client is not None else ReadOnlyDaemonClient()
            self._client = resolved_client
            self._service = ConversationalToolService(resolved_client)

    @property
    def client(self) -> ReadOnlyDaemonClient:
        return self._client

    @property
    def conversational_service(self) -> ConversationalToolService:
        return self._service

    def execute(self, tool_name: str, raw_args: Any = None) -> dict[str, Any]:
        """Dispatch `fi_investigate` with strict validation and error envelopes."""
        if tool_name != TOOL_INVESTIGATE:
            return _error_envelope(
                "unsupported_capability",
                f"Unknown M1-E3 investigation tool: {tool_name}",
            )
        return self.investigate(raw_args)

    def investigate(self, raw_args: Any = None) -> dict[str, Any]:
        """Validate arguments and assemble a structured read-only investigation package."""
        try:
            parsed = validate_investigate_args(raw_args)
        except ArgumentValidationError as exc:
            raw_target = raw_args.get("target") if isinstance(raw_args, dict) else None
            return _error_envelope(
                exc.error_code,
                exc.message,
                target=raw_target if isinstance(raw_target, str) else None,
            )

        target = parsed["target"]
        if target == "system":
            return self._investigate_system(parsed)
        if target == "domain":
            return self._investigate_domain(parsed)
        return self._investigate_incident(parsed)

    def _investigate_system(self, parsed: dict[str, Any]) -> dict[str, Any]:
        obs_limit: int = parsed["observation_limit"]
        inc_limit: int = parsed["incident_limit"]
        sources_queried: list[str] = ["GET /v1/health/system", "GET /v1/capabilities/freshness"]
        sources_failed: list[str] = []
        partial_errors: list[dict[str, str]] = []
        extra_notes: list[str] = []

        overview = self._service.execute("fi_get_system_overview", {})
        if not overview.get("ok"):
            code, msg = _extract_error(overview)
            return _error_envelope(code, msg, target="system")
        if overview.get("host") is not None or overview.get("journal_policy") is not None:
            sources_queried.append("GET /v1/overview")

        extra_notes.extend(str(n) for n in _as_list(overview.get("limitations")))

        # Supporting: active incidents
        sources_queried.append("GET /v1/incidents")
        incidents_out: list[dict[str, Any]] = []
        inc_resp = self._service.execute("fi_get_active_incidents", {"limit": inc_limit})
        if inc_resp.get("ok"):
            for item in _as_list(inc_resp.get("items"))[:inc_limit]:
                if isinstance(item, dict):
                    incidents_out.append(_tag_incident(item, source_reference="GET /v1/incidents"))
        else:
            code, msg = _extract_error(inc_resp)
            sources_failed.append("GET /v1/incidents")
            partial_errors.append({"source": "GET /v1/incidents", "error_code": code, "message": msg})

        # Supporting: collector status & journal policy
        sources_queried.append("GET /v1/probes/journal")
        collectors_block: dict[str, Any] = {
            "summary": {},
            "journal_policy": overview.get("journal_policy"),
            "items": [],
        }
        col_resp = self._service.execute("fi_get_collector_status", {"only_issues": False})
        if col_resp.get("ok"):
            collectors_block = {
                "summary": _as_dict(col_resp.get("summary")),
                "journal_policy": col_resp.get("journal_policy") or overview.get("journal_policy"),
                "items": [
                    c for c in _as_list(col_resp.get("collectors"))[:_MAX_COLLECTORS] if isinstance(c, dict)
                ],
            }
        else:
            code, msg = _extract_error(col_resp)
            sources_failed.append("GET /v1/capabilities/freshness")
            partial_errors.append(
                {"source": "GET /v1/capabilities/freshness", "error_code": code, "message": msg}
            )

        # Supporting: confirmed backend findings from non-healthy domains
        findings_out: list[dict[str, Any]] = []
        domains_map = _as_dict(overview.get("domains"))
        non_healthy_domains = [
            dom
            for dom in sorted(ALLOWED_DOMAINS)
            if _as_dict(domains_map.get(dom)).get("severity") not in {"healthy", None}
        ]
        for dom in non_healthy_domains:
            route = f"GET /v1/health/domains/{dom}"
            sources_queried.append(route)
            dom_resp = self._service.execute(
                "fi_get_domain_health",
                {"domain": dom, "include_observations": False},
            )
            if dom_resp.get("ok"):
                for f in _as_list(dom_resp.get("findings")):
                    if isinstance(f, dict) and len(findings_out) < _MAX_FINDINGS:
                        findings_out.append(
                            _tag_finding(f, domain=dom, relationship="system_domain_finding")
                        )
            else:
                code, msg = _extract_error(dom_resp)
                sources_failed.append(route)
                partial_errors.append({"source": route, "error_code": code, "message": msg})

        # Supporting: bounded contextual observations
        sources_queried.append("GET /v1/observations")
        observations_out: list[dict[str, Any]] = []
        obs_resp = self._service.execute("fi_get_observations", {"limit": obs_limit})
        if obs_resp.get("ok"):
            for raw_obs in _as_list(obs_resp.get("items"))[:obs_limit]:
                if isinstance(raw_obs, dict):
                    observations_out.append(
                        _tag_observation(
                            raw_obs,
                            evidence_kind="contextual_observation",
                            relationship="system_context_observation",
                            source_reference="GET /v1/observations",
                        )
                    )
        else:
            code, msg = _extract_error(obs_resp)
            sources_failed.append("GET /v1/observations")
            partial_errors.append({"source": "GET /v1/observations", "error_code": code, "message": msg})

        limitations = _collect_limitations(
            observations=observations_out,
            collectors=collectors_block["items"],
            journal_policy=collectors_block.get("journal_policy"),
            extra_notes=extra_notes,
            missing_relationships=[],
            partial_errors=partial_errors,
        )

        overall_severity = overview.get("overall_severity")
        status = "partial" if partial_errors else "complete"
        uncertainty = _build_uncertainty_notes(limitations, overall_severity=overall_severity)

        follow_ups: list[str] = []
        for dom in non_healthy_domains[:3]:
            follow_ups.append(
                f"Would you like a focused read-only domain investigation of '{dom}'?"
            )
        if incidents_out:
            first_id = incidents_out[0].get("incident_id")
            if isinstance(first_id, str) and first_id:
                follow_ups.append(
                    f"Would you like a detailed read-only incident investigation of '{first_id}'?"
                )
        if limitations["stale_data"] or limitations["unavailable_capabilities"]:
            follow_ups.append(
                "Would you like to inspect collector freshness and unavailable capabilities in detail?"
            )
        if not follow_ups:
            follow_ups.append(
                "Would you like to inspect a specific domain (hardware, power, storage, network, "
                "security, or services) in more detail?"
            )

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_INVESTIGATE,
            "investigation": {
                "target": "system",
                "target_id": None,
                "investigated_at": _utc_now_iso(),
                "status": status,
                "sources_queried": sorted(set(sources_queried)),
                "sources_failed": sorted(set(sources_failed)),
            },
            "summary": {
                "headline": overview.get("summary")
                or f"System overall severity is {overall_severity or 'unknown'}.",
                "overall_severity": overall_severity,
                "confidence": overview.get("confidence"),
                "evaluated_at": overview.get("evaluated_at"),
                "active_incident_count": overview.get("active_incident_count"),
                "domain_severities": {
                    dom: _as_dict(domains_map.get(dom)).get("severity")
                    for dom in sorted(ALLOWED_DOMAINS)
                },
                "host": overview.get("host"),
                "uncertainty": uncertainty,
                "source_references": sorted(set(sources_queried) - set(sources_failed)),
            },
            "findings": findings_out,
            "incidents": incidents_out,
            "observations": observations_out,
            "collectors": collectors_block,
            "limitations": limitations,
            "suggested_follow_up": follow_ups[:_MAX_FOLLOW_UPS],
        }

    def _investigate_domain(self, parsed: dict[str, Any]) -> dict[str, Any]:
        domain: str = parsed["domain"]
        obs_limit: int = parsed["observation_limit"]
        inc_limit: int = parsed["incident_limit"]
        primary_route = f"GET /v1/health/domains/{domain}"
        obs_route = f"GET /v1/observations?domain={domain}"
        sources_queried: list[str] = [primary_route, obs_route]
        sources_failed: list[str] = []
        partial_errors: list[dict[str, str]] = []
        extra_notes: list[str] = []

        dom_resp = self._service.execute(
            "fi_get_domain_health",
            {
                "domain": domain,
                "include_observations": False,
            },
        )
        if not dom_resp.get("ok"):
            code, msg = _extract_error(dom_resp)
            return _error_envelope(code, msg, target="domain", target_id=domain)

        extra_notes.extend(str(n) for n in _as_list(dom_resp.get("limitations")))

        findings_out = [
            _tag_finding(f, domain=domain, relationship="domain_confirmed_finding")
            for f in _as_list(dom_resp.get("findings"))[:_MAX_FINDINGS]
            if isinstance(f, dict)
        ]

        # Supporting: bounded domain observations (partial-failure tolerant)
        observations_out: list[dict[str, Any]] = []
        obs_resp = self._service.execute(
            "fi_get_observations",
            {"domain": domain, "limit": obs_limit},
        )
        if obs_resp.get("ok"):
            for o in _as_list(obs_resp.get("items"))[:obs_limit]:
                if isinstance(o, dict):
                    observations_out.append(
                        _tag_observation(
                            o,
                            evidence_kind="contextual_observation",
                            relationship="domain_observation",
                            source_reference=obs_route,
                        )
                    )
        else:
            code, msg = _extract_error(obs_resp)
            sources_failed.append(obs_route)
            partial_errors.append({"source": obs_route, "error_code": code, "message": msg})

        # Supporting: domain active incidents
        inc_route = f"GET /v1/incidents?domain={domain}"
        sources_queried.append(inc_route)
        incidents_out: list[dict[str, Any]] = []
        inc_resp = self._service.execute(
            "fi_get_active_incidents",
            {"domain": domain, "limit": inc_limit},
        )
        if inc_resp.get("ok"):
            for item in _as_list(inc_resp.get("items"))[:inc_limit]:
                if isinstance(item, dict):
                    incidents_out.append(_tag_incident(item, source_reference=inc_route))
        else:
            code, msg = _extract_error(inc_resp)
            sources_failed.append(inc_route)
            partial_errors.append({"source": inc_route, "error_code": code, "message": msg})

        # Supporting: collector status + journal policy
        sources_queried.extend(["GET /v1/capabilities/freshness", "GET /v1/probes/journal"])
        relevant_collectors: list[dict[str, Any]] = []
        journal_policy: dict[str, Any] | None = None
        col_summary: dict[str, Any] = {}
        col_resp = self._service.execute("fi_get_collector_status", {"only_issues": False})
        if col_resp.get("ok"):
            journal_policy = (
                col_resp.get("journal_policy")
                if isinstance(col_resp.get("journal_policy"), dict)
                else None
            )
            col_summary = _as_dict(col_resp.get("summary"))
            for item in _as_list(col_resp.get("collectors")):
                if not isinstance(item, dict):
                    continue
                cname = item.get("collector")
                if cname == domain or (
                    domain in {"security", "services"} and cname == "journal_probe"
                ):
                    relevant_collectors.append(item)
        else:
            code, msg = _extract_error(col_resp)
            sources_failed.append("GET /v1/capabilities/freshness")
            partial_errors.append(
                {"source": "GET /v1/capabilities/freshness", "error_code": code, "message": msg}
            )
            # Fall back to the domain capability/freshness returned on dom_resp
            relevant_collectors.append(
                {
                    "collector": domain,
                    "domain": domain,
                    "availability": _as_dict(dom_resp.get("capability")),
                    "freshness": _as_dict(dom_resp.get("freshness")),
                }
            )

        limitations = _collect_limitations(
            observations=observations_out,
            collectors=relevant_collectors,
            journal_policy=journal_policy,
            extra_notes=extra_notes,
            missing_relationships=[],
            partial_errors=partial_errors,
        )

        severity = dom_resp.get("severity")
        status = "partial" if partial_errors else "complete"
        uncertainty = _build_uncertainty_notes(limitations, overall_severity=severity)

        follow_ups: list[str] = []
        if incidents_out:
            first_id = incidents_out[0].get("incident_id")
            if isinstance(first_id, str) and first_id:
                follow_ups.append(
                    f"Would you like an incident investigation for '{first_id}' in domain '{domain}'?"
                )
        if limitations["permission_limited"] or limitations["journal_restrictions"]:
            follow_ups.append(
                f"Would you like to review why certain '{domain}' observations are permission-limited?"
            )
        follow_ups.append(
            "Would you like a full system investigation to check whether other domains are affected?"
        )

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_INVESTIGATE,
            "investigation": {
                "target": "domain",
                "target_id": domain,
                "investigated_at": _utc_now_iso(),
                "status": status,
                "sources_queried": sorted(set(sources_queried)),
                "sources_failed": sorted(set(sources_failed)),
            },
            "summary": {
                "headline": dom_resp.get("summary")
                or f"Domain '{domain}' severity is {severity or 'unknown'}.",
                "overall_severity": severity,
                "confidence": dom_resp.get("confidence"),
                "evaluated_at": dom_resp.get("evaluated_at"),
                "stale": dom_resp.get("stale"),
                "observation_count": dom_resp.get("observation_count"),
                "active_incident_count": len(incidents_out),
                "uncertainty": uncertainty,
                "source_references": sorted(set(sources_queried) - set(sources_failed)),
            },
            "findings": findings_out,
            "incidents": incidents_out,
            "observations": observations_out,
            "collectors": {
                "summary": col_summary,
                "journal_policy": journal_policy,
                "items": relevant_collectors[:_MAX_COLLECTORS],
            },
            "limitations": limitations,
            "suggested_follow_up": follow_ups[:_MAX_FOLLOW_UPS],
        }

    def _investigate_incident(self, parsed: dict[str, Any]) -> dict[str, Any]:
        incident_id: str = parsed["incident_id"]
        obs_limit: int = parsed["observation_limit"]
        primary_route = f"GET /v1/incidents/{incident_id}"
        sources_queried: list[str] = [primary_route]
        sources_failed: list[str] = []
        partial_errors: list[dict[str, str]] = []
        extra_notes: list[str] = []
        missing_relationships: list[str] = []

        inc_resp = self._service.execute("fi_get_incident_detail", {"incident_id": incident_id})
        if not inc_resp.get("ok"):
            code, msg = _extract_error(inc_resp)
            return _error_envelope(code, msg, target="incident", target_id=incident_id)

        raw_inc = _as_dict(inc_resp.get("incident"))
        tagged_inc = _tag_incident(raw_inc, source_reference=primary_route)
        incidents_out = [tagged_inc]

        inc_domain = raw_inc.get("domain")
        valid_domain = inc_domain if isinstance(inc_domain, str) and inc_domain in ALLOWED_DOMAINS else None
        linked_obs_ids: list[str] = [
            str(oid) for oid in _as_list(raw_inc.get("observation_ids")) if isinstance(oid, str) and oid
        ]
        linked_obs_set = set(linked_obs_ids)

        findings_out: list[dict[str, Any]] = []
        domain_severity: str | None = None

        # Supporting: associated domain health
        if valid_domain is not None:
            dom_route = f"GET /v1/health/domains/{valid_domain}"
            sources_queried.append(dom_route)
            dom_resp = self._service.execute(
                "fi_get_domain_health",
                {"domain": valid_domain, "include_observations": False},
            )
            if dom_resp.get("ok"):
                domain_severity = dom_resp.get("severity")
                extra_notes.extend(str(n) for n in _as_list(dom_resp.get("limitations")))
                inc_rule = raw_inc.get("rule_id")
                for f in _as_list(dom_resp.get("findings"))[:_MAX_FINDINGS]:
                    if not isinstance(f, dict):
                        continue
                    f_obs = set(_as_list(f.get("observation_ids")))
                    if (inc_rule and f.get("rule_id") == inc_rule) or (
                        linked_obs_set and bool(f_obs & linked_obs_set)
                    ):
                        rel = "matching_backend_finding"
                    else:
                        rel = "contextual_domain_finding_not_confirmed_cause"
                    findings_out.append(_tag_finding(f, domain=valid_domain, relationship=rel))
            else:
                code, msg = _extract_error(dom_resp)
                sources_failed.append(dom_route)
                partial_errors.append({"source": dom_route, "error_code": code, "message": msg})
        else:
            missing_relationships.append(
                "Incident domain is absent or outside known domains; associated domain health "
                "was not queried."
            )

        # Supporting: linked + contextual observations
        observations_by_id: dict[str, dict[str, Any]] = {}
        contextual_observations: list[dict[str, Any]] = []

        if valid_domain is not None:
            obs_route = f"GET /v1/observations?domain={valid_domain}"
            sources_queried.append(obs_route)
            fetch_limit = min(50, max(obs_limit, 25))
            obs_resp = self._service.execute(
                "fi_get_observations",
                {"domain": valid_domain, "limit": fetch_limit},
            )
            if obs_resp.get("ok"):
                for item in _as_list(obs_resp.get("items")):
                    if not isinstance(item, dict):
                        continue
                    oid = item.get("observation_id")
                    if isinstance(oid, str) and oid in linked_obs_set:
                        observations_by_id[oid] = _tag_observation(
                            item,
                            evidence_kind="linked_observation",
                            relationship="explicitly_linked_by_backend",
                            source_reference=obs_route,
                        )
                    else:
                        contextual_observations.append(
                            _tag_observation(
                                item,
                                evidence_kind="contextual_observation",
                                relationship="contextual_domain_evidence_not_confirmed_cause",
                                source_reference=obs_route,
                            )
                        )
            else:
                code, msg = _extract_error(obs_resp)
                sources_failed.append(obs_route)
                partial_errors.append({"source": obs_route, "error_code": code, "message": msg})

        # Direct bounded lookup for explicitly linked observation_ids not in the recent slice
        missing_linked_ids = [oid for oid in linked_obs_ids if oid not in observations_by_id]
        attempted_direct = 0
        for oid in missing_linked_ids:
            if attempted_direct >= min(_MAX_DIRECT_LINKED_LOOKUPS, obs_limit):
                break
            if not SAFE_RESOURCE_ID_RE.match(oid):
                continue
            attempted_direct += 1
            route = f"GET /v1/observations/{oid}"
            sources_queried.append(route)
            try:
                raw_detail = self._client.get_json(f"/v1/observations/{oid}")
                raw_obs = _as_dict(raw_detail.get("observation"))
                if raw_obs:
                    observations_by_id[oid] = _tag_observation(
                        _format_direct_observation(raw_obs),
                        evidence_kind="linked_observation",
                        relationship="explicitly_linked_by_backend",
                        source_reference=route,
                    )
            except DaemonClientError as exc:
                if exc.error_code != "not_found":
                    sources_failed.append(route)
                    partial_errors.append(
                        {"source": route, "error_code": exc.error_code, "message": exc.message}
                    )

        still_missing = [oid for oid in linked_obs_ids if oid not in observations_by_id]
        if still_missing:
            missing_relationships.append(
                f"{len(still_missing)} of {len(linked_obs_ids)} backend-linked observation ID(s) "
                "were not retrieved (bounded lookup or retention window)."
            )
        if not linked_obs_ids:
            missing_relationships.append(
                "Backend incident record includes no explicit observation_ids; any domain "
                "observations shown are contextual evidence only, not confirmed causation."
            )
        elif contextual_observations:
            missing_relationships.append(
                "Additional domain observations not listed in incident.observation_ids are "
                "included strictly as contextual evidence, not confirmed incident causation."
            )

        linked_list = [observations_by_id[oid] for oid in linked_obs_ids if oid in observations_by_id]
        remaining_slots = max(0, obs_limit - len(linked_list))
        observations_out = (linked_list[:obs_limit]) + contextual_observations[:remaining_slots]

        # Supporting: collector availability and freshness
        sources_queried.extend(["GET /v1/capabilities/freshness", "GET /v1/probes/journal"])
        relevant_collectors: list[dict[str, Any]] = []
        journal_policy: dict[str, Any] | None = None
        col_summary: dict[str, Any] = {}
        col_resp = self._service.execute("fi_get_collector_status", {"only_issues": False})
        if col_resp.get("ok"):
            journal_policy = (
                col_resp.get("journal_policy")
                if isinstance(col_resp.get("journal_policy"), dict)
                else None
            )
            col_summary = _as_dict(col_resp.get("summary"))
            for item in _as_list(col_resp.get("collectors")):
                if not isinstance(item, dict):
                    continue
                cname = item.get("collector")
                if (valid_domain and cname == valid_domain) or (
                    valid_domain in {"security", "services"} and cname == "journal_probe"
                ):
                    relevant_collectors.append(item)
        else:
            code, msg = _extract_error(col_resp)
            sources_failed.append("GET /v1/capabilities/freshness")
            partial_errors.append(
                {"source": "GET /v1/capabilities/freshness", "error_code": code, "message": msg}
            )

        limitations = _collect_limitations(
            observations=observations_out,
            collectors=relevant_collectors,
            journal_policy=journal_policy,
            extra_notes=extra_notes,
            missing_relationships=missing_relationships,
            partial_errors=partial_errors,
        )

        inc_severity = raw_inc.get("severity")
        status = "partial" if partial_errors else "complete"
        uncertainty = _build_uncertainty_notes(limitations, overall_severity=inc_severity)

        follow_ups: list[str] = []
        if valid_domain is not None:
            follow_ups.append(
                f"Would you like a broader read-only domain investigation of '{valid_domain}'?"
            )
        follow_ups.append(
            "Would you like a read-only system investigation to check for related active incidents?"
        )
        if limitations["journal_restrictions"] or limitations["permission_limited"]:
            follow_ups.append(
                "Would you like to inspect which telemetry fields are currently permission-limited?"
            )

        return {
            "ok": True,
            "mode": "read_only",
            "tool": TOOL_INVESTIGATE,
            "investigation": {
                "target": "incident",
                "target_id": incident_id,
                "investigated_at": _utc_now_iso(),
                "status": status,
                "sources_queried": sorted(set(sources_queried)),
                "sources_failed": sorted(set(sources_failed)),
            },
            "summary": {
                "headline": raw_inc.get("title")
                or f"Incident '{incident_id}' ({raw_inc.get('status') or 'unknown'}).",
                "overall_severity": inc_severity,
                "incident_status": raw_inc.get("status"),
                "associated_domain": valid_domain,
                "associated_domain_severity": domain_severity,
                "confidence": raw_inc.get("confidence"),
                "correlation_key": raw_inc.get("correlation_key"),
                "provenance": sanitize_error_text(raw_inc.get("provenance")),
                "linked_observation_count": len(linked_list),
                "contextual_observation_count": len(observations_out) - len(linked_list),
                "uncertainty": uncertainty,
                "source_references": sorted(set(sources_queried) - set(sources_failed)),
            },
            "findings": findings_out,
            "incidents": incidents_out,
            "observations": observations_out,
            "collectors": {
                "summary": col_summary,
                "journal_policy": journal_policy,
                "items": relevant_collectors[:_MAX_COLLECTORS],
            },
            "limitations": limitations,
            "suggested_follow_up": follow_ups[:_MAX_FOLLOW_UPS],
        }
