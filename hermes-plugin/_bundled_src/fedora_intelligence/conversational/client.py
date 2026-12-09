"""Strictly read-only AF_UNIX HTTP/1.1 client for canonical fi-daemon endpoints.

Security properties:
- Stdlib-only (`socket` + `http.client`) — runs identically in Python 3.14 (Hermes) and 3.15 (venv).
- Connects ONLY over fi-daemon's local AF_UNIX socket (never arbitrary TCP/HTTP URLs).
- Sends ONLY GET requests against an explicit read-only route allowlist.
- Enforces bounded socket timeout and maximum response payload size.
- Returns structured `DaemonClientError` without leaking raw filesystem paths or tracebacks.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fedora_intelligence.conversational.redaction import sanitize_error_text

ALLOWED_DOMAINS: frozenset[str] = frozenset(
    {"hardware", "power", "storage", "network", "security", "services"}
)
ALLOWED_SEVERITIES: frozenset[str] = frozenset(
    {"healthy", "info", "attention", "warning", "critical", "unknown"}
)
ALLOWED_AVAILABILITIES: frozenset[str] = frozenset(
    {
        "available",
        "unsupported",
        "not_detected",
        "permission_limited",
        "dependency_missing",
        "temporarily_unavailable",
        "disabled_by_policy",
        "unknown",
    }
)
SAFE_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")

_ALLOWED_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "/v1/status",
        "/v1/overview",
        "/v1/capabilities",
        "/v1/capabilities/freshness",
        "/v1/health/system",
        "/v1/observations",
        "/v1/incidents",
        "/v1/incidents/history",
        "/v1/probes/journal",
    }
)

DEFAULT_TIMEOUT_SECONDS = 2.0
MAX_TIMEOUT_SECONDS = 5.0
MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB safety cap


def default_daemon_socket_path() -> Path:
    """Resolve fi-daemon's private user AF_UNIX socket path."""
    override = os.environ.get("FI_SOCKET_PATH")
    if override:
        return Path(override)
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime:
        return Path(xdg_runtime) / "fedora-intelligence" / "daemon.sock"
    return Path(f"/run/user/{os.getuid()}") / "fedora-intelligence" / "daemon.sock"


def is_allowed_daemon_path(path: str) -> bool:
    """Strictly validate that a request target belongs to the read-only fi-daemon v1 allowlist."""
    if not path.startswith("/v1/") or ".." in path or "://" in path or "\r" in path or "\n" in path:
        return False
    base = path.split("?", 1)[0]
    if base in _ALLOWED_EXACT_PATHS:
        return True
    if base.startswith("/v1/health/domains/"):
        if "?" in path:
            return False
        return base[len("/v1/health/domains/") :] in ALLOWED_DOMAINS
    if base.startswith("/v1/incidents/"):
        if "?" in path:
            return False
        rid = base[len("/v1/incidents/") :]
        return bool(SAFE_RESOURCE_ID_RE.match(rid))
    if base.startswith("/v1/observations/"):
        if "?" in path:
            return False
        rid = base[len("/v1/observations/") :]
        return bool(SAFE_RESOURCE_ID_RE.match(rid))
    return False


@dataclass(frozen=True)
class DaemonClientError(Exception):
    """Structured, path-scrubbed error raised by `ReadOnlyDaemonClient`."""

    error_code: str
    message: str
    status_code: int | None = None

    def __str__(self) -> str:
        return f"{self.error_code}: {self.message}"


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTP/1.1 connection strictly bound to an AF_UNIX socket."""

    def __init__(self, socket_path: Path, timeout: float) -> None:
        super().__init__("fi-daemon.local", timeout=timeout)
        self._socket_path = str(socket_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


class ReadOnlyDaemonClient:
    """Strictly read-only GET client communicating exclusively with fi-daemon over AF_UNIX."""

    def __init__(
        self,
        socket_path: Path | None = None,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        self._socket_path = socket_path
        self._timeout = max(0.2, min(MAX_TIMEOUT_SECONDS, float(timeout_seconds)))
        self._max_response_bytes = max(4096, int(max_response_bytes))

    @property
    def socket_path(self) -> Path:
        return self._socket_path if self._socket_path is not None else default_daemon_socket_path()

    def is_socket_present(self) -> bool:
        try:
            return self.socket_path.exists()
        except OSError:
            return False

    def get_json(self, path: str, query: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute a strictly allowlisted GET request against fi-daemon and parse its JSON object."""
        target = f"{path}?{urlencode(query)}" if query else path
        if not is_allowed_daemon_path(target):
            raise DaemonClientError(
                error_code="invalid_arguments",
                message="Requested daemon route is outside the read-only allowlist.",
                status_code=400,
            )

        sock_path = self.socket_path
        if not sock_path.exists():
            raise DaemonClientError(
                error_code="daemon_offline",
                message="Fedora Intelligence daemon (fi-daemon) is not currently running or reachable.",
                status_code=503,
            )

        conn = _UnixHTTPConnection(sock_path, timeout=self._timeout)
        try:
            conn.request(
                "GET",
                target,
                headers={"Host": "fi-daemon.local", "Accept": "application/json", "Connection": "close"},
            )
            resp = conn.getresponse()
            raw = resp.read(self._max_response_bytes + 1)
            if len(raw) > self._max_response_bytes:
                raise DaemonClientError(
                    error_code="malformed_response",
                    message="fi-daemon response exceeded maximum allowed payload size.",
                    status_code=502,
                )
            status = resp.status
        except TimeoutError as exc:
            raise DaemonClientError(
                error_code="timeout",
                message="Timed out waiting for Fedora Intelligence daemon response.",
                status_code=504,
            ) from exc
        except (ConnectionRefusedError, FileNotFoundError) as exc:
            raise DaemonClientError(
                error_code="daemon_offline",
                message="Fedora Intelligence daemon (fi-daemon) is unavailable.",
                status_code=503,
            ) from exc
        except PermissionError as exc:
            raise DaemonClientError(
                error_code="permission_limited",
                message="Access to the Fedora Intelligence daemon socket was denied.",
                status_code=403,
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise DaemonClientError(
                error_code="daemon_offline",
                message=sanitize_error_text(str(exc)) or "Unable to communicate with fi-daemon.",
                status_code=503,
            ) from exc
        finally:
            conn.close()

        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DaemonClientError(
                error_code="malformed_response",
                message="fi-daemon returned invalid JSON.",
                status_code=502,
            ) from exc

        if not isinstance(parsed, dict):
            raise DaemonClientError(
                error_code="malformed_response",
                message="fi-daemon returned an unexpected JSON root type.",
                status_code=502,
            )

        if status == 404:
            msg = sanitize_error_text(str(parsed.get("message") or "Requested resource was not found."))
            raise DaemonClientError(error_code="not_found", message=msg or "Not found.", status_code=404)
        if status == 400:
            msg = sanitize_error_text(str(parsed.get("message") or "Invalid request parameters."))
            raise DaemonClientError(
                error_code="invalid_arguments", message=msg or "Invalid arguments.", status_code=400
            )
        if status >= 400:
            msg = sanitize_error_text(str(parsed.get("message") or f"Daemon returned HTTP {status}."))
            raise DaemonClientError(
                error_code="upstream_error", message=msg or f"Daemon HTTP {status}.", status_code=status
            )

        return parsed
