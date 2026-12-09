"""Read-only conversational intelligence layer for Fedora Intelligence (M1-E1)."""

from fedora_intelligence.conversational.client import (
    ALLOWED_AVAILABILITIES,
    ALLOWED_DOMAINS,
    ALLOWED_SEVERITIES,
    DaemonClientError,
    ReadOnlyDaemonClient,
    default_daemon_socket_path,
    is_allowed_daemon_path,
)
from fedora_intelligence.conversational.hermes_adapter import register_hermes_tools
from fedora_intelligence.conversational.redaction import redact_value, sanitize_error_text
from fedora_intelligence.conversational.schemas import (
    ALL_TOOL_NAMES,
    TOOL_ACTIVE_INCIDENTS,
    TOOL_COLLECTOR_STATUS,
    TOOL_DOMAIN_HEALTH,
    TOOL_INCIDENT_DETAIL,
    TOOL_OBSERVATIONS,
    TOOL_SCHEMAS,
    TOOL_SYSTEM_OVERVIEW,
    TOOLSET_NAME,
    ArgumentValidationError,
)
from fedora_intelligence.conversational.tools import ConversationalToolService

__all__ = [
    "ALL_TOOL_NAMES",
    "ALLOWED_AVAILABILITIES",
    "ALLOWED_DOMAINS",
    "ALLOWED_SEVERITIES",
    "ArgumentValidationError",
    "ConversationalToolService",
    "DaemonClientError",
    "ReadOnlyDaemonClient",
    "TOOLSET_NAME",
    "TOOL_ACTIVE_INCIDENTS",
    "TOOL_COLLECTOR_STATUS",
    "TOOL_DOMAIN_HEALTH",
    "TOOL_INCIDENT_DETAIL",
    "TOOL_OBSERVATIONS",
    "TOOL_SCHEMAS",
    "TOOL_SYSTEM_OVERVIEW",
    "default_daemon_socket_path",
    "is_allowed_daemon_path",
    "redact_value",
    "register_hermes_tools",
    "sanitize_error_text",
]
