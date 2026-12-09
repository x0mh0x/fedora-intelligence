"""Explicit SQLite schema versioning and transactional forward migrations for fi-daemon."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime

SCHEMA_VERSION = 2


class DatabaseSchemaError(RuntimeError):
    """Raised when the SQLite database schema version is unsupported or corrupt."""


def _migrate_v1(conn: sqlite3.Connection) -> None:
    """Initial M1-B raw metrics, collector capabilities, and daemon events tables."""
    statements = (
        """
        CREATE TABLE IF NOT EXISTS metrics_raw (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recorded_at TEXT NOT NULL,
            cpu_usage_percent REAL,
            load_avg_1m REAL,
            mem_used_percent REAL,
            mem_available_bytes INTEGER,
            psi_cpu_some_avg10 REAL,
            psi_memory_some_avg10 REAL,
            psi_io_some_avg10 REAL
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_metrics_raw_recorded_at
            ON metrics_raw (recorded_at DESC)
        """,
        """
        CREATE TABLE IF NOT EXISTS collector_capabilities (
            collector TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            reason TEXT,
            payload_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS daemon_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            payload_json TEXT NOT NULL
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_daemon_events_created_at
            ON daemon_events (created_at DESC)
        """,
    )
    for stmt in statements:
        conn.execute(stmt)


def _migrate_v2(conn: sqlite3.Connection) -> None:
    """Additive M1-C3 normalized observations, incidents, and incident-observation link tables.

    Uses individual `conn.execute` statements (never `executescript`) so the entire v2
    migration executes inside one explicit SQLite transaction with full atomic rollback.
    """
    statements = (
        """
        CREATE TABLE IF NOT EXISTS observations (
            observation_id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            feature TEXT NOT NULL,
            observation_type TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            correlation_key TEXT,
            availability TEXT NOT NULL,
            stale INTEGER NOT NULL DEFAULT 0,
            confidence TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            payload_json TEXT NOT NULL
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_observations_domain_collected
            ON observations (domain, collected_at DESC)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_observations_fingerprint
            ON observations (fingerprint, collected_at DESC)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_observations_collected_at
            ON observations (collected_at DESC)
        """,
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL UNIQUE,
            rule_id TEXT NOT NULL,
            domain TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            title TEXT NOT NULL,
            explanation TEXT NOT NULL,
            correlation_key TEXT,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            last_evaluated_at TEXT NOT NULL,
            resolved_at TEXT,
            occurrence_count INTEGER NOT NULL DEFAULT 1,
            healthy_streak INTEGER NOT NULL DEFAULT 0,
            confidence TEXT NOT NULL,
            provenance TEXT NOT NULL,
            payload_json TEXT NOT NULL
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_status_severity
            ON incidents (status, severity)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_domain_status
            ON incidents (domain, status)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_correlation_key
            ON incidents (correlation_key)
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_incidents_last_seen
            ON incidents (last_seen_at DESC)
        """,
        """
        CREATE TABLE IF NOT EXISTS incident_observations (
            incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
            observation_id TEXT NOT NULL,
            linked_at TEXT NOT NULL,
            PRIMARY KEY (incident_id, observation_id)
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS idx_incident_observations_obs
            ON incident_observations (observation_id)
        """,
    )
    for stmt in statements:
        conn.execute(stmt)


MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "Initial M1-B raw metrics, collector capabilities, and daemon events tables", _migrate_v1),
    (2, "Additive M1-C3 normalized observations, incidents, and correlation link tables", _migrate_v2),
]


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied migration version, or 0 if uninitialized."""
    cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'")
    if cur.fetchone() is None:
        return 0
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    return int(row[0]) if row is not None else 0


def apply_migrations(conn: sqlite3.Connection, *, target_version: int = SCHEMA_VERSION) -> int:
    """Apply pending migrations atomically up to `target_version` and return resulting version."""
    if target_version < 1 or target_version > SCHEMA_VERSION:
        raise DatabaseSchemaError(
            f"Unsupported target schema version {target_version}; supported range is 1..{SCHEMA_VERSION}"
        )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL,
            description TEXT NOT NULL
        )
        """
    )
    if conn.in_transaction:
        conn.commit()

    current = get_schema_version(conn)
    if current < 0:
        raise DatabaseSchemaError(f"Invalid negative schema version {current} in schema_migrations")
    if current > SCHEMA_VERSION:
        raise DatabaseSchemaError(
            f"Database schema version {current} is newer than supported version {SCHEMA_VERSION}; "
            "refusing unsafe downgrade."
        )

    for version, description, fn in MIGRATIONS:
        if version <= current or version > target_version:
            continue
        try:
            conn.execute("BEGIN")
            fn(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?)",
                (version, datetime.now(tz=UTC).isoformat(), description),
            )
            conn.execute("COMMIT")
            current = version
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise DatabaseSchemaError(f"Failed applying migration v{version}: {exc}") from exc

    return current
