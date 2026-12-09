"""Strict JSON Schema and untrusted-argument validator for `fi_investigate` (M1-E3).

Isolated from M1-E1 modules so live Hermes 6-tool registration remains untouched.
Stdlib-only: compatible with both `.venv` (Python 3.15) and Hermes isolated Python 3.14 (`-I`).
"""

from __future__ import annotations

from typing import Any

from fedora_intelligence.conversational.client import ALLOWED_DOMAINS, SAFE_RESOURCE_ID_RE
from fedora_intelligence.conversational.schemas import ArgumentValidationError

TOOL_INVESTIGATE = "fi_investigate"
ALLOWED_TARGETS: frozenset[str] = frozenset({"system", "domain", "incident"})

_SORTED_TARGETS = ["system", "domain", "incident"]
_SORTED_DOMAINS = sorted(ALLOWED_DOMAINS)

DEFAULT_OBSERVATION_LIMIT = 15
MAX_OBSERVATION_LIMIT = 50
DEFAULT_INCIDENT_LIMIT = 15
MAX_INCIDENT_LIMIT = 50

INVESTIGATE_TOOL_SCHEMA: dict[str, Any] = {
    "name": TOOL_INVESTIGATE,
    "description": (
        "Read-only contextual investigation package from Fedora Intelligence. "
        "Assembles existing system health, confirmed backend findings, active incidents, "
        "bounded observations, collector availability/freshness, and explicit visibility "
        "limitations for a 'system', 'domain', or 'incident' target without taking actions."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "enum": _SORTED_TARGETS,
                "description": "Investigation scope: 'system', 'domain', or 'incident'.",
            },
            "domain": {
                "type": "string",
                "enum": _SORTED_DOMAINS,
                "description": (
                    "Required when target='domain'. Must be omitted for 'system' or 'incident'."
                ),
            },
            "incident_id": {
                "type": "string",
                "minLength": 1,
                "maxLength": 96,
                "description": (
                    "Required when target='incident'. Exact incident identifier. "
                    "Must be omitted for 'system' or 'domain'."
                ),
            },
            "observation_limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_OBSERVATION_LIMIT,
                "default": DEFAULT_OBSERVATION_LIMIT,
                "description": (
                    f"Maximum bounded observations to include (1-{MAX_OBSERVATION_LIMIT})."
                ),
            },
            "incident_limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_INCIDENT_LIMIT,
                "default": DEFAULT_INCIDENT_LIMIT,
                "description": (
                    f"Maximum bounded active incidents to include for system/domain targets "
                    f"(1-{MAX_INCIDENT_LIMIT})."
                ),
            },
        },
        "required": ["target"],
        "additionalProperties": False,
    },
}


def _validate_bounded_int(
    raw_value: Any,
    *,
    field: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    if raw_value is None:
        return default
    if isinstance(raw_value, bool) or not isinstance(raw_value, int):
        raise ArgumentValidationError(
            "invalid_arguments",
            f"'{field}' must be an integer between {minimum} and {maximum}.",
        )
    if raw_value < minimum or raw_value > maximum:
        raise ArgumentValidationError(
            "invalid_arguments",
            f"'{field}' must be between {minimum} and {maximum}.",
        )
    return raw_value


def validate_investigate_args(raw_args: Any) -> dict[str, Any]:
    """Strictly validate untrusted arguments for `fi_investigate`."""
    if not isinstance(raw_args, dict):
        raise ArgumentValidationError("invalid_arguments", "Arguments must be a JSON object.")

    allowed_keys = {"target", "domain", "incident_id", "observation_limit", "incident_limit"}
    unknown = sorted(set(raw_args.keys()) - allowed_keys)
    if unknown:
        raise ArgumentValidationError(
            "invalid_arguments",
            f"Unexpected argument(s): {', '.join(unknown)}.",
        )

    target = raw_args.get("target")
    if not isinstance(target, str) or target not in ALLOWED_TARGETS:
        raise ArgumentValidationError(
            "invalid_arguments",
            f"'target' is required and must be one of: {', '.join(_SORTED_TARGETS)}.",
        )

    obs_limit = _validate_bounded_int(
        raw_args.get("observation_limit"),
        field="observation_limit",
        default=DEFAULT_OBSERVATION_LIMIT,
        minimum=1,
        maximum=MAX_OBSERVATION_LIMIT,
    )
    inc_limit = _validate_bounded_int(
        raw_args.get("incident_limit"),
        field="incident_limit",
        default=DEFAULT_INCIDENT_LIMIT,
        minimum=1,
        maximum=MAX_INCIDENT_LIMIT,
    )

    raw_domain = raw_args.get("domain")
    raw_incident_id = raw_args.get("incident_id")

    if target == "system":
        if raw_domain is not None:
            raise ArgumentValidationError(
                "invalid_arguments",
                "'domain' is not permitted when target='system'.",
            )
        if raw_incident_id is not None:
            raise ArgumentValidationError(
                "invalid_arguments",
                "'incident_id' is not permitted when target='system'.",
            )
        return {
            "target": "system",
            "domain": None,
            "incident_id": None,
            "observation_limit": obs_limit,
            "incident_limit": inc_limit,
        }

    if target == "domain":
        if raw_incident_id is not None:
            raise ArgumentValidationError(
                "invalid_arguments",
                "'incident_id' is not permitted when target='domain'.",
            )
        if not isinstance(raw_domain, str) or not raw_domain.strip():
            raise ArgumentValidationError(
                "invalid_arguments",
                "'domain' is required when target='domain'.",
            )
        domain = raw_domain.strip()
        if domain not in ALLOWED_DOMAINS:
            raise ArgumentValidationError(
                "unsupported_domain",
                f"Unsupported domain '{domain}'. Supported domains: {', '.join(_SORTED_DOMAINS)}.",
            )
        return {
            "target": "domain",
            "domain": domain,
            "incident_id": None,
            "observation_limit": obs_limit,
            "incident_limit": inc_limit,
        }

    # target == "incident"
    if raw_domain is not None:
        raise ArgumentValidationError(
            "invalid_arguments",
            "'domain' is not permitted when target='incident'.",
        )
    if not isinstance(raw_incident_id, str) or not raw_incident_id.strip():
        raise ArgumentValidationError(
            "invalid_arguments",
            "'incident_id' is required when target='incident'.",
        )
    incident_id = raw_incident_id.strip()
    if (
        ".." in incident_id
        or "/" in incident_id
        or "\\" in incident_id
        or not SAFE_RESOURCE_ID_RE.match(incident_id)
    ):
        raise ArgumentValidationError(
            "invalid_arguments",
            "'incident_id' must match the safe incident identifier format.",
        )
    return {
        "target": "incident",
        "domain": None,
        "incident_id": incident_id,
        "observation_limit": obs_limit,
        "incident_limit": inc_limit,
    }
