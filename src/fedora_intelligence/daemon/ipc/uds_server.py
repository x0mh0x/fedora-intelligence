"""Primary local IPC server: hardened HTTP/1.1 + SSE over AF_UNIX (mode 0600).

Security properties:
- Restrictive directory (0700) and socket (0600) permissions.
- Safe stale-socket detection (never unlinks a live listener or non-socket file).
- Kernel SO_PEERCRED inspection enforcing peer UID == daemon UID + caller logging.
- Strict read timeout and max header size enforcement (prevents slowloris/memory abuse).
- Structural read-only routing: ONLY GET is accepted; all other methods return 405.
- Strict Pydantic v2 validation (`extra="forbid"`) on query parameters.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import socket
import stat
import struct
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from pydantic import ValidationError

from fedora_intelligence.common.models import (
    ErrorResponse,
    MetricsHistoryQuery,
    PeerIdentity,
)
from fedora_intelligence.common.models_m1c3 import (
    ALL_DOMAINS,
    IncidentsQuery,
    ObservationsQuery,
)
from fedora_intelligence.daemon.service import FedoraIntelligenceService
from fedora_intelligence.daemon.storage import StorageError

logger = logging.getLogger(__name__)

_SAFE_RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")

# Canonical read-only route catalog exported for automated contract tests.
ALLOWED_READ_ONLY_ROUTES: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/v1/health"),
        ("GET", "/v1/status"),
        ("GET", "/v1/overview"),
        ("GET", "/v1/capabilities"),
        ("GET", "/v1/capabilities/freshness"),
        ("GET", "/v1/metrics/history"),
        ("GET", "/v1/probes/journal"),
        ("GET", "/v1/events"),
        ("GET", "/v1/health/system"),
        ("GET", "/v1/health/domains/{domain}"),
        ("GET", "/v1/observations"),
        ("GET", "/v1/observations/{observation_id}"),
        ("GET", "/v1/incidents"),
        ("GET", "/v1/incidents/history"),
        ("GET", "/v1/incidents/{incident_id}"),
    }
)

_HTTP_STATUS_TEXT: dict[int, str] = {
    200: "OK",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    408: "Request Timeout",
    413: "Payload Too Large",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
}


def read_peer_identity(sock: socket.socket | None) -> PeerIdentity | None:
    """Extract kernel-verified PID/UID/GID via SO_PEERCRED on Linux AF_UNIX sockets."""
    if sock is None:
        return None
    so_peercred = getattr(socket, "SO_PEERCRED", None)
    if so_peercred is None:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, so_peercred, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        comm: str | None = None
        if pid > 0:
            try:
                comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()[:64]
            except OSError:
                comm = None
        return PeerIdentity(pid=pid, uid=uid, gid=gid, comm=comm)
    except OSError:
        return None


class UnixSocketIpcServer:
    """Hardened strictly read-only HTTP/1.1 + SSE server over AF_UNIX."""

    def __init__(
        self,
        service: FedoraIntelligenceService,
        *,
        allowed_uid: int | None = None,
    ) -> None:
        self._service = service
        self._config = service.config
        self._allowed_uid = os.geteuid() if allowed_uid is None else allowed_uid
        self._server: asyncio.AbstractServer | None = None
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._shutting_down = False

    @property
    def socket_path(self) -> Path:
        return self._config.socket_path

    async def start(self) -> None:
        """Prepare 0700 parent dir, validate/remove stale socket, bind 0600 AF_UNIX."""
        sock_path = self._config.socket_path
        parent = sock_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        os.chmod(parent, 0o700)

        self._prepare_socket_path(sock_path)

        prev_umask = os.umask(0o177)
        try:
            self._server = await asyncio.start_unix_server(
                self._handle_client,
                path=str(sock_path),
            )
        finally:
            os.umask(prev_umask)

        os.chmod(sock_path, 0o600)
        logger.info(
            "AF_UNIX IPC server listening",
            extra={"socket_path": str(sock_path), "mode": "0600"},
        )

    async def stop(self) -> None:
        """Gracefully close server, cancel active SSE streams, and remove socket file."""
        self._shutting_down = True
        for task in list(self._active_tasks):
            task.cancel()
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        self._cleanup_socket_file()
        logger.info("AF_UNIX IPC server stopped")

    def _prepare_socket_path(self, sock_path: Path) -> None:
        if not sock_path.exists() and not sock_path.is_symlink():
            return
        st = sock_path.lstat()
        if not stat.S_ISSOCK(st.st_mode):
            raise RuntimeError(f"Refusing to overwrite non-socket path at {sock_path}")
        # Probe whether another active daemon is already listening on this socket.
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(str(sock_path))
        except OSError:
            # Stale socket left by a crashed process; safe to unlink.
            sock_path.unlink(missing_ok=True)
        else:
            probe.close()
            raise RuntimeError(f"Another fi-daemon instance is already listening at {sock_path}")
        finally:
            probe.close()

    def _cleanup_socket_file(self) -> None:
        sock_path = self._config.socket_path
        try:
            if sock_path.exists() and stat.S_ISSOCK(sock_path.lstat().st_mode):
                sock_path.unlink(missing_ok=True)
        except OSError:
            pass

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._active_tasks.add(task)
        try:
            sock = writer.get_extra_info("socket")
            peer = read_peer_identity(sock)
            if peer is None or peer.uid != self._allowed_uid:
                logger.warning(
                    "Rejected unauthorized AF_UNIX peer",
                    extra={"peer": peer.model_dump() if peer else None},
                )
                await self._write_error(
                    writer,
                    403,
                    "unauthorized_peer",
                    "Peer credentials do not match the daemon user account",
                )
                return

            try:
                raw_head = await asyncio.wait_for(
                    self._read_http_header_block(reader),
                    timeout=self._config.ipc_read_timeout_seconds,
                )
            except TimeoutError:
                await self._write_error(writer, 408, "request_timeout", "Timed out waiting for HTTP request")
                return
            except ValueError as exc:
                code = 431 if "exceeds" in str(exc) else 400
                await self._write_error(writer, code, "invalid_request", str(exc))
                return

            if not raw_head:
                return

            parsed = self._parse_request_line(raw_head)
            if parsed is None:
                await self._write_error(writer, 400, "malformed_request", "Malformed HTTP request line")
                return

            method, target, http_version = parsed
            if http_version not in {"HTTP/1.0", "HTTP/1.1"}:
                await self._write_error(
                    writer, 400, "unsupported_http_version", f"Unsupported HTTP version: {http_version}"
                )
                return

            if method != "GET":
                logger.warning(
                    "Rejected non-GET IPC request",
                    extra={"method": method, "target": target, "peer_pid": peer.pid, "peer_comm": peer.comm},
                )
                await self._write_error(
                    writer,
                    405,
                    "method_not_allowed",
                    "fi-daemon is structurally read-only; only GET is permitted",
                    extra_headers={"Allow": "GET"},
                )
                return

            split = urlsplit(target)
            path = split.path
            raw_query_pairs = parse_qsl(split.query, keep_blank_values=True)

            logger.debug(
                "IPC request",
                extra={"method": method, "path": path, "peer_pid": peer.pid, "peer_comm": peer.comm},
            )

            if path == "/v1/events":
                if raw_query_pairs:
                    await self._write_error(
                        writer, 400, "invalid_query", "Unexpected query parameters on /v1/events"
                    )
                    return
                await self._handle_sse(writer)
                return

            await self._dispatch_get(writer, path, raw_query_pairs)
        except asyncio.CancelledError:
            pass
        except Exception as exc:  # noqa: BLE001
            logger.exception("Unhandled AF_UNIX IPC error", extra={"error": str(exc)})
            with contextlib.suppress(OSError):
                await self._write_error(writer, 500, "internal_error", "Internal daemon error")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass
            if task is not None:
                self._active_tasks.discard(task)

    async def _read_http_header_block(self, reader: asyncio.StreamReader) -> bytes:
        buf = bytearray()
        max_bytes = self._config.ipc_max_request_bytes
        while b"\r\n\r\n" not in buf:
            chunk = await reader.read(min(2048, max_bytes - len(buf) + 1))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ValueError(f"HTTP header block exceeds maximum size of {max_bytes} bytes")
        return bytes(buf)

    @staticmethod
    def _parse_request_line(raw_head: bytes) -> tuple[str, str, str] | None:
        try:
            head_text = raw_head.split(b"\r\n\r\n", 1)[0].decode("ascii")
        except UnicodeDecodeError:
            return None
        lines = head_text.split("\r\n")
        if not lines:
            return None
        parts = lines[0].split(" ")
        if len(parts) != 3:
            return None
        method, target, version = parts
        if not method or not target.startswith("/"):
            return None
        return method, target, version

    async def _dispatch_get(
        self,
        writer: asyncio.StreamWriter,
        path: str,
        query_pairs: list[tuple[str, str]],
    ) -> None:
        if path in {"/v1/health", "/v1/status"}:
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", f"Unexpected query parameters on {path}"
                )
                return
            await self._write_json(writer, 200, self._service.get_status().model_dump(mode="json"))
            return

        if path == "/v1/overview":
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/overview"
                )
                return
            await self._write_json(writer, 200, self._service.get_overview().model_dump(mode="json"))
            return

        if path == "/v1/capabilities":
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/capabilities"
                )
                return
            await self._write_json(writer, 200, self._service.get_capabilities().model_dump(mode="json"))
            return

        if path == "/v1/probes/journal":
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/probes/journal"
                )
                return
            await self._write_json(writer, 200, self._service.get_journal_probe().model_dump(mode="json"))
            return

        if path == "/v1/metrics/history":
            query_dict: dict[str, Any] = {}
            for key, val in query_pairs:
                if key in query_dict:
                    await self._write_error(
                        writer, 400, "duplicate_query_param", f"Duplicate query parameter: {key}"
                    )
                    return
                query_dict[key] = val
            try:
                parsed_query = MetricsHistoryQuery.model_validate(query_dict)
            except ValidationError as exc:
                await self._write_error(
                    writer,
                    400,
                    "validation_error",
                    "Invalid query parameters",
                    details={"errors": exc.errors(include_url=False)},
                )
                return
            try:
                resp = self._service.get_metrics_history(parsed_query)
            except StorageError as exc:
                await self._write_error(writer, 500, "storage_error", str(exc))
                return
            await self._write_json(writer, 200, resp.model_dump(mode="json"))
            return

        if path == "/v1/capabilities/freshness":
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/capabilities/freshness"
                )
                return
            await self._write_json(
                writer, 200, self._service.get_capabilities_freshness().model_dump(mode="json")
            )
            return

        if path == "/v1/health/system":
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/health/system"
                )
                return
            await self._write_json(writer, 200, self._service.get_system_health().model_dump(mode="json"))
            return

        if path.startswith("/v1/health/domains/"):
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/health/domains"
                )
                return
            domain_raw = path[len("/v1/health/domains/") :]
            if domain_raw not in ALL_DOMAINS:
                await self._write_error(
                    writer, 400, "invalid_domain", f"Unsupported intelligence domain: {domain_raw}"
                )
                return
            resp_dom = self._service.get_domain_health(domain_raw)
            await self._write_json(writer, 200, resp_dom.model_dump(mode="json"))
            return

        if path == "/v1/observations":
            qdict = await self._parse_unique_query_dict(writer, query_pairs)
            if qdict is None:
                return
            try:
                obs_q = ObservationsQuery.model_validate(qdict)
            except ValidationError as exc:
                await self._write_error(
                    writer,
                    400,
                    "validation_error",
                    "Invalid query parameters",
                    details={"errors": exc.errors(include_url=False)},
                )
                return
            await self._write_json(writer, 200, self._service.get_observations(obs_q).model_dump(mode="json"))
            return

        if path.startswith("/v1/observations/"):
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/observations/{id}"
                )
                return
            obs_id = path[len("/v1/observations/") :]
            if not _SAFE_RESOURCE_ID_RE.match(obs_id):
                await self._write_error(writer, 400, "invalid_id", "Invalid observation identifier")
                return
            detail = self._service.get_observation_detail(obs_id)
            if detail is None:
                await self._write_error(writer, 404, "not_found", f"Observation not found: {obs_id}")
                return
            await self._write_json(writer, 200, detail.model_dump(mode="json"))
            return

        if path in {"/v1/incidents", "/v1/incidents/history"}:
            qdict = await self._parse_unique_query_dict(writer, query_pairs)
            if qdict is None:
                return
            try:
                inc_q = IncidentsQuery.model_validate(qdict)
            except ValidationError as exc:
                await self._write_error(
                    writer,
                    400,
                    "validation_error",
                    "Invalid query parameters",
                    details={"errors": exc.errors(include_url=False)},
                )
                return
            inc_resp = (
                self._service.get_active_incidents(inc_q)
                if path == "/v1/incidents"
                else self._service.get_incident_history(inc_q)
            )
            await self._write_json(writer, 200, inc_resp.model_dump(mode="json"))
            return

        if path.startswith("/v1/incidents/"):
            if query_pairs:
                await self._write_error(
                    writer, 400, "invalid_query", "Unexpected query parameters on /v1/incidents/{id}"
                )
                return
            inc_id = path[len("/v1/incidents/") :]
            if not _SAFE_RESOURCE_ID_RE.match(inc_id):
                await self._write_error(writer, 400, "invalid_id", "Invalid incident identifier")
                return
            inc_detail = self._service.get_incident_detail(inc_id)
            if inc_detail is None:
                await self._write_error(writer, 404, "not_found", f"Incident not found: {inc_id}")
                return
            await self._write_json(writer, 200, inc_detail.model_dump(mode="json"))
            return

        await self._write_error(writer, 404, "not_found", f"Unknown read-only endpoint: {path}")

    async def _parse_unique_query_dict(
        self,
        writer: asyncio.StreamWriter,
        query_pairs: list[tuple[str, str]],
    ) -> dict[str, Any] | None:
        query_dict: dict[str, Any] = {}
        for key, val in query_pairs:
            if key in query_dict:
                await self._write_error(
                    writer, 400, "duplicate_query_param", f"Duplicate query parameter: {key}"
                )
                return None
            query_dict[key] = val
        return query_dict

    async def _handle_sse(self, writer: asyncio.StreamWriter) -> None:
        header = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream; charset=utf-8\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        writer.write(header)

        initial = {
            "api_version": "v1",
            "mode": "read_only",
            "type": "daemon.status",
            "payload": self._service.get_status().model_dump(mode="json"),
        }
        writer.write(f"event: daemon.status\ndata: {json.dumps(initial, separators=(',', ':'))}\n\n".encode())
        await writer.drain()

        queue = self._service.subscribe_events()
        try:
            while not self._shutting_down:
                try:
                    frame = await asyncio.wait_for(queue.get(), timeout=15.0)
                    ev_type = str(frame.get("type", "message"))
                    writer.write(
                        f"event: {ev_type}\ndata: {json.dumps(frame, separators=(',', ':'))}\n\n".encode()
                    )
                    await writer.drain()
                except TimeoutError:
                    writer.write(b": keepalive\n\n")
                    await writer.drain()
        except (OSError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            self._service.unsubscribe_events(queue)

    async def _write_json(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        reason = _HTTP_STATUS_TEXT.get(status_code, "Error")
        headers = [
            f"HTTP/1.1 {status_code} {reason}",
            "Content-Type: application/json; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Connection: close",
            "X-Content-Type-Options: nosniff",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                headers.append(f"{k}: {v}")
        writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
        await writer.drain()

    async def _write_error(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        error_code: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        err = ErrorResponse(error_code=error_code, message=message, details=details)
        await self._write_json(writer, status_code, err.model_dump(mode="json"), extra_headers=extra_headers)
