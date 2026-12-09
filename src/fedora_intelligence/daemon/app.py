"""fi-daemon lifecycle manager, signal handling, sd_notify, and CLI entry point."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import sys
from typing import Any

from fedora_intelligence.common.config import DaemonConfig
from fedora_intelligence.common.logging_utils import configure_logging
from fedora_intelligence.daemon.ipc import DbusServiceAdapter, UnixSocketIpcServer
from fedora_intelligence.daemon.service import FedoraIntelligenceService
from fedora_intelligence.daemon.storage import StateRepository, StorageError

logger = logging.getLogger(__name__)


def _sd_notify(state: str) -> None:
    """Send systemd sd_notify status when running under Type=notify."""
    try:
        from systemd import daemon as sd_daemon

        sd_daemon.notify(state)
    except Exception:  # noqa: BLE001
        pass


class FedoraIntelligenceDaemon:
    """Top-level async lifecycle controller for fi-daemon."""

    def __init__(
        self,
        config: DaemonConfig,
        *,
        service: FedoraIntelligenceService | None = None,
    ) -> None:
        self._config = config
        self._repository = service.repository if service is not None else StateRepository(config.db_path)
        self._service = service or FedoraIntelligenceService(config, self._repository)
        self._uds = UnixSocketIpcServer(self._service)
        self._dbus = DbusServiceAdapter(self._service)
        self._stop_event = asyncio.Event()
        self._bg_tasks: list[asyncio.Task[Any]] = []
        self._started = False

    @property
    def service(self) -> FedoraIntelligenceService:
        return self._service

    async def start(self) -> None:
        """Initialize persistence, run initial collection, bind IPC, and start loops."""
        if os.geteuid() == 0:
            raise RuntimeError("fi-daemon refuses to run as root; run as an unprivileged user service")

        self._repository.initialize()
        self._repository.record_event(
            event_type="daemon.starting",
            severity="info",
            summary="fi-daemon initializing (M1-B read-only)",
            payload={"pid": os.getpid(), "uid": os.geteuid()},
        )

        # Two rapid baseline reads (0.05s apart) establish an immediate CPU delta when possible.
        await self._service.collect_once()
        await asyncio.sleep(0.05)
        await self._service.collect_once()
        self._service.flush_metrics()

        await self._uds.start()
        await self._dbus.start()

        self._bg_tasks = [
            asyncio.create_task(self._sample_loop(), name="fi-sample-loop"),
            asyncio.create_task(self._flush_loop(), name="fi-flush-loop"),
        ]
        self._started = True
        self._repository.record_event(
            event_type="daemon.ready",
            severity="info",
            summary="fi-daemon ready",
            payload={
                "socket_path": str(self._config.socket_path),
                "dbus_registered": self._dbus.connected,
            },
        )
        _sd_notify("READY=1")
        logger.info("fi-daemon ready", extra={"pid": os.getpid(), "uid": os.geteuid()})

    def request_shutdown(self) -> None:
        self._stop_event.set()

    async def run_until_stopped(self) -> None:
        await self.start()
        try:
            await self._stop_event.wait()
        finally:
            await self.stop()

    async def stop(self) -> None:
        """Gracefully stop background loops, flush SQLite buffer, and release IPC."""
        if not self._started and self._uds.socket_path.exists():
            await self._uds.stop()
        _sd_notify("STOPPING=1")
        self._stop_event.set()

        for task in self._bg_tasks:
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._bg_tasks.clear()

        await self._dbus.stop()
        await self._uds.stop()

        try:
            flushed = self._service.flush_metrics()
            self._repository.record_event(
                event_type="daemon.stopped",
                severity="info",
                summary="fi-daemon stopped cleanly",
                payload={"flushed_metrics": flushed},
            )
        except StorageError as exc:
            logger.warning("Failed flushing metrics during shutdown", extra={"error": str(exc)})
        finally:
            self._repository.close()
            self._started = False

        logger.info("fi-daemon shutdown complete")

    async def _sample_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self._config.sample_interval_seconds,
                )
                break
            except TimeoutError:
                pass

            await self._service.collect_once()
            if self._dbus.connected:
                status_json = json.dumps(
                    {
                        "api_version": "v1",
                        "mode": "read_only",
                        "status": self._service.get_status().status,
                    },
                    separators=(",", ":"),
                )
                self._dbus.emit_snapshot_updated(status_json)

    async def _flush_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self._config.flush_interval_seconds,
                )
                break
            except TimeoutError:
                pass

            try:
                flushed = self._service.flush_metrics()
                pruned = self._service.prune_old_metrics()
                logger.debug(
                    "SQLite batch maintenance complete",
                    extra={"flushed_metrics": flushed, "pruned_metrics": pruned},
                )
            except StorageError as exc:
                logger.error("SQLite flush/prune failed", extra={"error": str(exc)})


async def _run_daemon_async(config: DaemonConfig) -> None:
    daemon = FedoraIntelligenceDaemon(config)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, daemon.request_shutdown)
    await daemon.run_until_stopped()


def main() -> int:
    """CLI entry point for fi-daemon."""
    config = DaemonConfig.from_env()
    configure_logging(config.log_level)
    try:
        asyncio.run(_run_daemon_async(config))
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:  # noqa: BLE001
        logger.exception("fi-daemon fatal startup error", extra={"error": str(exc)})
        return 1


if __name__ == "__main__":
    sys.exit(main())
