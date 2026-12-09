"""Strict JSON Schemas and untrusted-argument validators for M1-E1 conversational tools.

Every tool schema enforces:
- Explicit parameter types and bounded ranges.
- `additionalProperties: False` so unexpected/injected parameters are rejected.
- Clear, non-overlapping read-only descriptions so Hermes Agent selects the right tool.
"""

from __future__ import annotations

import re
from typing import Any

from fedora_intelligence.conversational.client import (
    ALLOWED_AVAILABILITIES,
    ALLOWED_DOMAINS,
    ALLOWED_SEVERITIES,
    SAFE_RESOURCE_ID_RE,
)

TOOLSET_NAME = "fedora_intelligence"

TOOL_SYSTEM_OVERVIEW = "fi_get_system_overview"
TOOL_DOMAIN_HEALTH = "fi_get_domain_health"
TOOL_ACTIVE_INCIDENTS = "fi_get_active_incidents"
TOOL_INCIDENT_DETAIL = "fi_get_incident_detail"
TOOL_OBSERVATIONS = "fi_get_observations"
TOOL_COLLECTOR_STATUS = "fi_get_collector_status"

ALL_TOOL_NAMES: tuple[str, ...] = (
    TOOL_SYSTEM_OVERVIEW,
    TOOL_DOMAIN_HEALTH,
    TOOL_ACTIVE_INCIDENTS,
    TOOL_INCIDENT_DETAIL,
    TOOL_OBSERVATIONS,
    TOOL_COLLECTOR_STATUS,
)

_SAFE_FEATURE_RE = re.compile(r"^[A-Za-z0-9._:/ -]{1,128}$")
_SAFE_OBS_TYPE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_SAFE_COLLECTOR_RE = re.compile(r"^[a-z0-9_]{1,64}$")

_SORTED_DOMAINS = sorted(ALLOWED_DOMAINS)
_SORTED_SEVERITIES = ["healthy", "info", "attention", "warning", "critical", "unknown"]
_SORTED_AVAILABILITIES = sorted(ALLOWED_AVAILABILITIES)


class ArgumentValidationError(ValueError):
    """Raised when untrusted tool arguments fail strict validation."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    TOOL_SYSTEM_OVERVIEW: {
        "name": TOOL_SYSTEM_OVERVIEW,
        "description": (
            "Read-only Fedora Workstation system-health summary from Fedora Intelligence. "
            "Returns overall severity, all six domain summaries, active incident count, "
            "collector availability, freshness posture, journal policy, and capability limitations. "
            "Use this first for general questions like 'How is my ThinkPad/Fedora system doing?'."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
    },
    TOOL_DOMAIN_HEALTH: {
        "name": TOOL_DOMAIN_HEALTH,
        "description": (
            "Read-only detailed health assessment for one Fedora Intelligence domain "
            "(hardware, power, storage, network, security, or services). Returns domain severity, "
            "deterministic findings, freshness, capability limitations, and bounded observations."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": _SORTED_DOMAINS,
                    "description": "Intelligence domain to inspect.",
                },
                "include_observations": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include bounded normalized observations for this domain.",
                },
                "observation_limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "default": 25,
                    "description": "Maximum number of domain observations to include (1-50).",
                },
            },
            "required": ["domain"],
            "additionalProperties": False,
        },
    },
    TOOL_ACTIVE_INCIDENTS: {
        "name": TOOL_ACTIVE_INCIDENTS,
        "description": (
            "Read-only list of currently active correlated incidents detected by Fedora Intelligence. "
            "Supports optional domain and severity filters and a bounded result limit (1-100)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": _SORTED_DOMAINS,
                    "description": "Optional domain filter.",
                },
                "severity": {
                    "type": "string",
                    "enum": _SORTED_SEVERITIES,
                    "description": "Optional severity filter.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 25,
                    "description": "Maximum number of active incidents to return (1-100).",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    },
    TOOL_INCIDENT_DETAIL: {
        "name": TOOL_INCIDENT_DETAIL,
        "description": (
            "Read-only full detail for a single Fedora Intelligence incident by incident_id, "
            "including lifecycle status, recurrence, correlation key, provenance, and linked observation IDs."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "incident_id": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 96,
                    "description": "Exact incident identifier (e.g. from fi_get_active_incidents).",
                },
            },
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    TOOL_OBSERVATIONS: {
        "name": TOOL_OBSERVATIONS,
        "description": (
            "Read-only bounded normalized system observations from Fedora Intelligence. "
            "Filter by domain, exact feature, observation_type, or availability (limit 1-100). "
            "Sensitive keys are redacted and unavailable/permission-limited values remain null (never zero). "
            "Note: normalized observations do not carry severity; use fi_get_domain_health or "
            "fi_get_active_incidents for severity."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "enum": _SORTED_DOMAINS,
                    "description": "Optional domain filter.",
                },
                "feature": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 128,
                    "description": "Optional exact feature name (e.g. battery_charge, selinux_status).",
                },
                "observation_type": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 64,
                    "description": "Optional observation type filter (e.g. metric, state).",
                },
                "availability": {
                    "type": "string",
                    "enum": _SORTED_AVAILABILITIES,
                    "description": "Optional feature availability filter (e.g. permission_limited).",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 25,
                    "description": "Maximum number of observations to return (1-100).",
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    },
    TOOL_COLLECTOR_STATUS: {
        "name": TOOL_COLLECTOR_STATUS,
        "description": (
            "Read-only collector capability availability and observation freshness status. "
            "Explains what Fedora Intelligence can currently observe, collection intervals, "
            "last successful timestamps, sanitized errors, permission limits, and journal scope policy. "
            "Availability and freshness are reported as strictly independent dimensions."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "collector": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 64,
                    "description": "Optional collector name (e.g. hardware, storage, journal_probe).",
                },
                "only_issues": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "When true, return only degraded, unavailable, stale, "
                        "failing, or feature-limited collectors."
                    ),
                },
            },
            "required": [],
            "additionalProperties": False,
        },
    },
}


def _ensure_dict(raw_args: Any) -> dict[str, Any]:
    if raw_args is None:
        return {}
    if not isinstance(raw_args, dict):
        raise ArgumentValidationError("invalid_arguments", "Tool arguments must be a JSON object.")
    return raw_args


def _reject_unknown_keys(args: dict[str, Any], allowed: frozenset[str]) -> None:
    extra = sorted(set(args.keys()) - allowed)
    if extra:
        raise ArgumentValidationError(
            "invalid_arguments",
            f"Unsupported argument(s): {', '.join(extra)}.",
        )


def _parse_bounded_int(
    value: Any,
    *,
    field: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ArgumentValidationError("invalid_arguments", f"'{field}' must be an integer.")
    if value < minimum or value > maximum:
        raise ArgumentValidationError(
            "invalid_arguments",
            f"'{field}' must be between {minimum} and {maximum}.",
        )
    return value


def _parse_bool(value: Any, *, field: str, default: bool) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ArgumentValidationError("invalid_arguments", f"'{field}' must be a boolean.")
    return value


def _parse_domain(value: Any, *, required: bool) -> str | None:
    if value is None:
        if required:
            raise ArgumentValidationError("invalid_arguments", "'domain' is required.")
        return None
    if not isinstance(value, str):
        raise ArgumentValidationError("invalid_arguments", "'domain' must be a string.")
    clean = value.strip().lower()
    if clean not in ALLOWED_DOMAINS:
        raise ArgumentValidationError(
            "unsupported_domain",
            f"Unsupported domain '{clean}'. Supported domains: {', '.join(_SORTED_DOMAINS)}.",
        )
    return clean


def validate_system_overview_args(raw_args: Any) -> dict[str, Any]:
    args = _ensure_dict(raw_args)
    _reject_unknown_keys(args, frozenset())
    return {}


def validate_domain_health_args(raw_args: Any) -> dict[str, Any]:
    args = _ensure_dict(raw_args)
    _reject_unknown_keys(args, frozenset({"domain", "include_observations", "observation_limit"}))
    domain = _parse_domain(args.get("domain"), required=True)
    include_obs = _parse_bool(args.get("include_observations"), field="include_observations", default=True)
    limit = _parse_bounded_int(
        args.get("observation_limit"), field="observation_limit", default=25, minimum=1, maximum=50
    )
    return {"domain": domain, "include_observations": include_obs, "observation_limit": limit}


def validate_active_incidents_args(raw_args: Any) -> dict[str, Any]:
    args = _ensure_dict(raw_args)
    _reject_unknown_keys(args, frozenset({"domain", "severity", "limit"}))
    domain = _parse_domain(args.get("domain"), required=False)
    severity_raw = args.get("severity")
    severity: str | None = None
    if severity_raw is not None:
        if not isinstance(severity_raw, str) or severity_raw.strip().lower() not in ALLOWED_SEVERITIES:
            raise ArgumentValidationError(
                "invalid_arguments",
                f"Unsupported severity. Allowed: {', '.join(_SORTED_SEVERITIES)}.",
            )
        severity = severity_raw.strip().lower()
    limit = _parse_bounded_int(args.get("limit"), field="limit", default=25, minimum=1, maximum=100)
    return {"domain": domain, "severity": severity, "limit": limit}


def validate_incident_detail_args(raw_args: Any) -> dict[str, Any]:
    args = _ensure_dict(raw_args)
    _reject_unknown_keys(args, frozenset({"incident_id"}))
    raw_id = args.get("incident_id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ArgumentValidationError("invalid_arguments", "'incident_id' must be a non-empty string.")
    clean = raw_id.strip()
    if ".." in clean or not SAFE_RESOURCE_ID_RE.match(clean):
        raise ArgumentValidationError(
            "invalid_arguments",
            "Invalid 'incident_id' format. Only alphanumeric characters and "
            ". _ : - (max 96 chars) are allowed.",
        )
    return {"incident_id": clean}


def validate_observations_args(raw_args: Any) -> dict[str, Any]:
    args = _ensure_dict(raw_args)
    _reject_unknown_keys(args, frozenset({"domain", "feature", "observation_type", "availability", "limit"}))
    domain = _parse_domain(args.get("domain"), required=False)

    feature: str | None = None
    if args.get("feature") is not None:
        raw_f = args["feature"]
        if not isinstance(raw_f, str) or not _SAFE_FEATURE_RE.match(raw_f.strip()) or ".." in raw_f:
            raise ArgumentValidationError("invalid_arguments", "Invalid 'feature' filter string.")
        feature = raw_f.strip()

    obs_type: str | None = None
    if args.get("observation_type") is not None:
        raw_t = args["observation_type"]
        if not isinstance(raw_t, str) or not _SAFE_OBS_TYPE_RE.match(raw_t.strip()):
            raise ArgumentValidationError("invalid_arguments", "Invalid 'observation_type' filter string.")
        obs_type = raw_t.strip()

    availability: str | None = None
    if args.get("availability") is not None:
        raw_a = args["availability"]
        if not isinstance(raw_a, str) or raw_a.strip().lower() not in ALLOWED_AVAILABILITIES:
            raise ArgumentValidationError(
                "invalid_arguments",
                f"Unsupported availability. Allowed: {', '.join(_SORTED_AVAILABILITIES)}.",
            )
        availability = raw_a.strip().lower()

    limit = _parse_bounded_int(args.get("limit"), field="limit", default=25, minimum=1, maximum=100)
    return {
        "domain": domain,
        "feature": feature,
        "observation_type": obs_type,
        "availability": availability,
        "limit": limit,
    }


def validate_collector_status_args(raw_args: Any) -> dict[str, Any]:
    args = _ensure_dict(raw_args)
    _reject_unknown_keys(args, frozenset({"collector", "only_issues"}))
    collector: str | None = None
    if args.get("collector") is not None:
        raw_c = args["collector"]
        if not isinstance(raw_c, str) or not _SAFE_COLLECTOR_RE.match(raw_c.strip().lower()):
            raise ArgumentValidationError("invalid_arguments", "Invalid 'collector' name format.")
        collector = raw_c.strip().lower()
    only_issues = _parse_bool(args.get("only_issues"), field="only_issues", default=False)
    return {"collector": collector, "only_issues": only_issues}
