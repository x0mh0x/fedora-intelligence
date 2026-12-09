"""Sensitive-key redaction, traceback stripping, and path scrubbing for conversational outputs.

Stdlib-only so this module runs identically in both the project venv (Python 3.15)
and Hermes Agent's isolated runtime (Python 3.14).
"""

from __future__ import annotations

import re
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(?:password|secret|token|psk|api_?key|credential|private_?key|authorization|cookie|passphrase)",
    re.IGNORECASE,
)
_INLINE_SECRET_RE = re.compile(
    r"\b(?:token|password|secret|psk|api_?key|authorization|passphrase)\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_SENSITIVE_PATH_RE = re.compile(r"/(?:home|run/user|root|etc/shadow|var/lib)/[^\s'\"`]+")

_MAX_DEPTH = 6
_MAX_LIST_ITEMS = 100
_MAX_STRING_LEN = 512
_MAX_ERROR_LEN = 220


def redact_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact sensitive keys and bound deeply nested payloads without coercing None to 0."""
    if depth > _MAX_DEPTH:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        cleaned = _INLINE_SECRET_RE.sub("[redacted]", value)
        if len(cleaned) > _MAX_STRING_LEN:
            return f"{cleaned[:_MAX_STRING_LEN]}..."
        return cleaned
    if isinstance(value, list):
        return [redact_value(item, depth=depth + 1) for item in value[:_MAX_LIST_ITEMS]]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _SENSITIVE_KEY_RE.search(key_str):
                out[key_str] = "[redacted]"
            else:
                out[key_str] = redact_value(v, depth=depth + 1)
        return out
    return str(value)


def sanitize_error_text(message: str | None) -> str | None:
    """Strip stack traces, scrub private filesystem paths, and redact inline secrets."""
    if not message:
        return None
    lines = [line.strip() for line in message.splitlines() if line.strip()]
    summary = next(
        (
            line
            for line in lines
            if not line.startswith("Traceback")
            and not line.startswith('File "')
            and not line.startswith("at ")
        ),
        lines[0] if lines else "",
    )
    if not summary:
        return "Error details redacted"
    scrubbed = _INLINE_SECRET_RE.sub("[redacted]", summary)
    scrubbed = _SENSITIVE_PATH_RE.sub("<local-path>", scrubbed)
    if len(scrubbed) > _MAX_ERROR_LEN:
        return f"{scrubbed[:_MAX_ERROR_LEN]}..."
    return scrubbed
