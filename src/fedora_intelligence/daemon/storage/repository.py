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
from fedora_intelligence.common.models_m1c3 import (
    IncidentRecord,
    NormalizedObservation,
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

    # ------------------------------------------------------------------
    # Additive M1-C3 Persistence: Observations & Incidents (SQLite v2)
    # ------------------------------------------------------------------

    def insert_observations_batch(self, observations: list[NormalizedObservation]) -> int:
        """Persist normalized observations in one atomic transaction."""
        if not observations:
            return 0
        conn = self._require_conn()
        rows = [
            (
                obs.observation_id,
                obs.domain,
                obs.feature,
                obs.observation_type,
                obs.fingerprint,
                obs.correlation_key,
                obs.availability,
                1 if obs.freshness.stale else 0,
                obs.confidence,
                obs.collected_at.isoformat(),
                obs.model_dump_json(),
            )
            for obs in observations
        ]
        try:
            conn.execute("BEGIN")
            conn.executemany(
                """
                INSERT OR REPLACE INTO observations (
                    observation_id,
                    domain,
                    feature,
                    observation_type,
                    fingerprint,
                    correlation_key,
                    availability,
                    stale,
                    confidence,
                    collected_at,
                    payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            conn.execute("COMMIT")
            return len(rows)
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed inserting observations batch: {exc}") from exc

    def query_observations(
        self,
        *,
        domain: str | None = None,
        feature: str | None = None,
        limit: int = 100,
    ) -> list[NormalizedObservation]:
        """Query persisted normalized observations ordered newest-first."""
        conn = self._require_conn()
        clauses: list[str] = []
        params: list[Any] = []
        if domain is not None:
            clauses.append("domain = ?")
            params.append(domain)
        if feature is not None:
            clauses.append("feature = ?")
            params.append(feature)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        try:
            cur = conn.execute(
                f"""
                SELECT payload_json
                FROM observations
                {where_sql}
                ORDER BY collected_at DESC, observation_id DESC
                LIMIT ?
                """,
                tuple(params),
            )
            return [
                NormalizedObservation.model_validate_json(str(row["payload_json"])) for row in cur.fetchall()
            ]
        except (sqlite3.Error, ValueError) as exc:
            raise StorageError(f"Failed querying observations: {exc}") from exc

    def get_observation_by_id(self, observation_id: str) -> NormalizedObservation | None:
        conn = self._require_conn()
        try:
            row = conn.execute(
                "SELECT payload_json FROM observations WHERE observation_id = ?",
                (observation_id,),
            ).fetchone()
            if row is None:
                return None
            return NormalizedObservation.model_validate_json(str(row["payload_json"]))
        except (sqlite3.Error, ValueError) as exc:
            raise StorageError(f"Failed fetching observation {observation_id}: {exc}") from exc

    def upsert_incidents_batch(self, incidents: list[IncidentRecord]) -> int:
        """Atomically upsert incidents (deduplicated by unique fingerprint) and link observations."""
        if not incidents:
            return 0
        conn = self._require_conn()
        linked_at = datetime.now(tz=UTC).isoformat()
        try:
            conn.execute("BEGIN")
            for inc in incidents:
                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id,
                        fingerprint,
                        rule_id,
                        domain,
                        severity,
                        status,
                        title,
                        explanation,
                        correlation_key,
                        first_seen_at,
                        last_seen_at,
                        last_evaluated_at,
                        resolved_at,
                        occurrence_count,
                        healthy_streak,
                        confidence,
                        provenance,
                        payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(fingerprint) DO UPDATE SET
                        severity = excluded.severity,
                        status = excluded.status,
                        title = excluded.title,
                        explanation = excluded.explanation,
                        correlation_key = excluded.correlation_key,
                        last_seen_at = excluded.last_seen_at,
                        last_evaluated_at = excluded.last_evaluated_at,
                        resolved_at = excluded.resolved_at,
                        occurrence_count = excluded.occurrence_count,
                        healthy_streak = excluded.healthy_streak,
                        confidence = excluded.confidence,
                        provenance = excluded.provenance,
                        payload_json = excluded.payload_json
                    """,
                    (
                        inc.incident_id,
                        inc.fingerprint,
                        inc.rule_id,
                        inc.domain,
                        inc.severity,
                        inc.status,
                        inc.title,
                        inc.explanation,
                        inc.correlation_key,
                        inc.first_seen_at.isoformat(),
                        inc.last_seen_at.isoformat(),
                        inc.last_evaluated_at.isoformat(),
                        inc.resolved_at.isoformat() if inc.resolved_at else None,
                        inc.occurrence_count,
                        inc.healthy_streak,
                        inc.confidence,
                        inc.provenance,
                        inc.model_dump_json(),
                    ),
                )
                for obs_id in inc.observation_ids:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO incident_observations (
                            incident_id, observation_id, linked_at
                        ) VALUES (?, ?, ?)
                        """,
                        (inc.incident_id, obs_id, linked_at),
                    )
            conn.execute("COMMIT")
            return len(incidents)
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed upserting incidents batch: {exc}") from exc

    def query_incidents(
        self,
        *,
        domain: str | None = None,
        status: str | None = None,
        severity: str | None = None,
        active_only: bool = False,
        limit: int = 50,
    ) -> list[IncidentRecord]:
        """Query persisted incidents with optional filters ordered by last_seen_at DESC."""
        conn = self._require_conn()
        clauses: list[str] = []
        params: list[Any] = []
        if active_only:
            clauses.append("status IN ('active', 'acknowledged')")
        if domain is not None:
            clauses.append("domain = ?")
            params.append(domain)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        try:
            cur = conn.execute(
                f"""
                SELECT payload_json
                FROM incidents
                {where_sql}
                ORDER BY last_seen_at DESC, incident_id ASC
                LIMIT ?
                """,
                tuple(params),
            )
            return [IncidentRecord.model_validate_json(str(row["payload_json"])) for row in cur.fetchall()]
        except (sqlite3.Error, ValueError) as exc:
            raise StorageError(f"Failed querying incidents: {exc}") from exc

    def get_incident_by_id(self, incident_id: str) -> IncidentRecord | None:
        conn = self._require_conn()
        try:
            row = conn.execute(
                "SELECT payload_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                return None
            return IncidentRecord.model_validate_json(str(row["payload_json"]))
        except (sqlite3.Error, ValueError) as exc:
            raise StorageError(f"Failed fetching incident {incident_id}: {exc}") from exc

    def list_incident_observation_ids(self, incident_id: str) -> list[str]:
        """Return observation IDs linked to an incident via incident_observations."""
        conn = self._require_conn()
        try:
            cur = conn.execute(
                "SELECT observation_id FROM incident_observations "
                "WHERE incident_id = ? ORDER BY linked_at ASC",
                (incident_id,),
            )
            return [str(row["observation_id"]) for row in cur.fetchall()]
        except sqlite3.Error as exc:
            raise StorageError(f"Failed listing linked observations for {incident_id}: {exc}") from exc

    def prune_observations_older_than(self, retention_hours: int) -> int:
        """Delete normalized observations older than retention_hours."""
        conn = self._require_conn()
        cutoff = (datetime.now(tz=UTC) - timedelta(hours=retention_hours)).isoformat()
        try:
            conn.execute("BEGIN")
            cur = conn.execute("DELETE FROM observations WHERE collected_at < ?", (cutoff,))
            conn.execute("COMMIT")
            return int(cur.rowcount or 0)
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed pruning old observations: {exc}") from exc

    def prune_resolved_incidents_older_than(self, retention_days: int) -> int:
        """Delete resolved incidents older than retention_days (cascades incident_observations)."""
        conn = self._require_conn()
        cutoff = (datetime.now(tz=UTC) - timedelta(days=retention_days)).isoformat()
        try:
            conn.execute("BEGIN")
            cur = conn.execute(
                "DELETE FROM incidents "
                "WHERE status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < ?",
                (cutoff,),
            )
            conn.execute("COMMIT")
            return int(cur.rowcount or 0)
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise StorageError(f"Failed pruning old resolved incidents: {exc}") from exc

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
