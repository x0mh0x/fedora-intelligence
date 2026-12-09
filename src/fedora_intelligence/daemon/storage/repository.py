"""SQLite WAL repository for fi-daemon state persistence."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fedora_intelligence.common.models import (
    CollectorCapability,
    HostMetricsSnapshot,
    PersistedMetricPoint,
)

from .migrations import DatabaseSchemaError, apply_migrations, get_schema_version

logger = logging.getLogger(__name__)


class StorageError(RuntimeError):
    """Raised when a persistence operation fails."""


class StateRepository:
    """Repository encapsulating SQLite WAL lifecycle, transactions, and queries."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._conn: sqlite3.Connection | None = None
        self._schema_version: int = 0
        self._wal_enabled: bool = False

    @property
    def db_path(self) -> Path:
        return self._db_path

    @property
    def schema_version(self) -> int:
        return self._schema_version

    @property
    def wal_enabled(self) -> bool:
        return self._wal_enabled

    def initialize(self) -> None:
        """Create directory/file with restrictive permissions, enable WAL, and run migrations."""
        try:
            parent = self._db_path.parent
            parent.mkdir(parents=True, exist_ok=True)
            os.chmod(parent, 0o700)

            conn = sqlite3.connect(
                str(self._db_path),
                timeout=5.0,
                isolation_level=None,  # Explicit transaction control
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            if self._db_path.exists():
                os.chmod(self._db_path, 0o600)

            mode_row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
            journal_mode = str(mode_row[0]).lower() if mode_row else ""
            self._wal_enabled = journal_mode == "wal"
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=5000")

            integrity = conn.execute("PRAGMA quick_check").fetchone()
            if integrity is None or str(integrity[0]).lower() != "ok":
                conn.close()
                raise StorageError(f"SQLite integrity check failed: {integrity}")

            version = apply_migrations(conn)
            self._conn = conn
            self._schema_version = version
            logger.info(
                "SQLite repository initialized",
                extra={
                    "db_path": str(self._db_path),
                    "schema_version": self._schema_version,
                    "wal_enabled": self._wal_enabled,
                },
            )
        except DatabaseSchemaError:
            raise
        except (sqlite3.Error, OSError) as exc:
            raise StorageError(f"Failed to initialize SQLite database at {self._db_path}: {exc}") from exc

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise StorageError("StateRepository is not initialized")
        return self._conn

    def current_schema_version(self) -> int:
        conn = self._require_conn()
        return get_schema_version(conn)

    def insert_metrics_batch(self, snapshots: list[HostMetricsSnapshot]) -> int:
        """Persist a batch of HostMetricsSnapshot records in one atomic transaction."""
        if not snapshots:
            return 0
        conn = self._require_conn()
        rows = [
            (
                snap.collected_at.isoformat(),
                snap.cpu_usage_percent,
                snap.load_avg_1m,
                snap.mem_used_percent,
                snap.mem_available_bytes,
                snap.psi_cpu_some_avg10,
                snap.psi_memory_some_avg10,
                snap.psi_io_some_avg10,
            )
            for snap in snapshots
        ]
        try:
            conn.execute("BEGIN")
            conn.executemany(
                """
                INSERT INTO metrics_raw (
                    recorded_at,
                    cpu_usage_percent,
                    load_avg_1m,
                    mem_used_percent,
                    mem_available_bytes,
                    psi_cpu_some_avg10,
                    psi_memory_some_avg10,
                    psi_io_some_avg10
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            conn.execute("COMMIT")
            return len(rows)
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed inserting metrics batch: {exc}") from exc

    def query_metrics_history(
        self,
        *,
        limit: int = 60,
        since_minutes: int | None = None,
    ) -> list[PersistedMetricPoint]:
        """Query persisted raw host metrics ordered newest-first."""
        conn = self._require_conn()
        try:
            if since_minutes is not None:
                cutoff = (datetime.now(tz=UTC) - timedelta(minutes=since_minutes)).isoformat()
                cur = conn.execute(
                    """
                    SELECT id, recorded_at, cpu_usage_percent, load_avg_1m,
                           mem_used_percent, mem_available_bytes,
                           psi_cpu_some_avg10, psi_memory_some_avg10, psi_io_some_avg10
                    FROM metrics_raw
                    WHERE recorded_at >= ?
                    ORDER BY recorded_at DESC, id DESC
                    LIMIT ?
                    """,
                    (cutoff, limit),
                )
            else:
                cur = conn.execute(
                    """
                    SELECT id, recorded_at, cpu_usage_percent, load_avg_1m,
                           mem_used_percent, mem_available_bytes,
                           psi_cpu_some_avg10, psi_memory_some_avg10, psi_io_some_avg10
                    FROM metrics_raw
                    ORDER BY recorded_at DESC, id DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
            items = [
                PersistedMetricPoint(
                    id=int(row["id"]),
                    recorded_at=datetime.fromisoformat(str(row["recorded_at"])),
                    cpu_usage_percent=row["cpu_usage_percent"],
                    load_avg_1m=row["load_avg_1m"],
                    mem_used_percent=row["mem_used_percent"],
                    mem_available_bytes=row["mem_available_bytes"],
                    psi_cpu_some_avg10=row["psi_cpu_some_avg10"],
                    psi_memory_some_avg10=row["psi_memory_some_avg10"],
                    psi_io_some_avg10=row["psi_io_some_avg10"],
                )
                for row in cur.fetchall()
            ]
            return items
        except (sqlite3.Error, ValueError) as exc:
            raise StorageError(f"Failed querying metrics history: {exc}") from exc

    def upsert_capability(self, capability: CollectorCapability) -> None:
        """Insert or update the latest capability report for a collector."""
        conn = self._require_conn()
        payload_json = capability.model_dump_json()
        try:
            conn.execute("BEGIN")
            conn.execute(
                """
                INSERT INTO collector_capabilities (
                    collector, status, reason, payload_json, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(collector) DO UPDATE SET
                    status = excluded.status,
                    reason = excluded.reason,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (
                    capability.collector,
                    capability.status,
                    capability.reason,
                    payload_json,
                    capability.last_checked_at.isoformat(),
                ),
            )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed upserting capability {capability.collector}: {exc}") from exc

    def list_capabilities(self) -> list[CollectorCapability]:
        """Return all persisted collector capabilities ordered by collector name."""
        conn = self._require_conn()
        try:
            cur = conn.execute("SELECT payload_json FROM collector_capabilities ORDER BY collector ASC")
            return [
                CollectorCapability.model_validate_json(str(row["payload_json"])) for row in cur.fetchall()
            ]
        except (sqlite3.Error, ValueError) as exc:
            raise StorageError(f"Failed listing capabilities: {exc}") from exc

    def record_event(
        self,
        *,
        event_type: str,
        severity: str,
        summary: str,
        payload: dict[str, Any] | None = None,
    ) -> int:
        """Record a structured daemon lifecycle or probe event."""
        conn = self._require_conn()
        try:
            conn.execute("BEGIN")
            cur = conn.execute(
                """
                INSERT INTO daemon_events (
                    created_at, event_type, severity, summary, payload_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    datetime.now(tz=UTC).isoformat(),
                    event_type,
                    severity,
                    summary,
                    json.dumps(payload or {}, default=str, separators=(",", ":")),
                ),
            )
            conn.execute("COMMIT")
            return int(cur.lastrowid or 0)
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed recording daemon event: {exc}") from exc

    def prune_metrics_older_than(self, retention_hours: int) -> int:
        """Delete raw metrics older than retention_hours and return deleted row count."""
        conn = self._require_conn()
        cutoff = (datetime.now(tz=UTC) - timedelta(hours=retention_hours)).isoformat()
        try:
            conn.execute("BEGIN")
            cur = conn.execute("DELETE FROM metrics_raw WHERE recorded_at < ?", (cutoff,))
            conn.execute("COMMIT")
            return int(cur.rowcount or 0)
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed pruning old metrics: {exc}") from exc

    def close(self) -> None:
        """Close SQLite connection cleanly."""
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    @staticmethod
    def _safe_rollback(conn: sqlite3.Connection) -> None:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
