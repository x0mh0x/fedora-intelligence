"""Explicit SQLite schema versioning and forward migrations for fi-daemon."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from datetime import UTC, datetime

SCHEMA_VERSION = 1


class DatabaseSchemaError(RuntimeError):
    """Raised when the SQLite database schema version is unsupported or corrupt."""


def _migrate_v1(conn: sqlite3.Connection) -> None:
    conn.executescript(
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
        );

        CREATE INDEX IF NOT EXISTS idx_metrics_raw_recorded_at
            ON metrics_raw (recorded_at DESC);

        CREATE TABLE IF NOT EXISTS collector_capabilities (
            collector TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            reason TEXT,
            payload_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS daemon_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            summary TEXT NOT NULL,
            payload_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_daemon_events_created_at
            ON daemon_events (created_at DESC);
        """
    )


MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "Initial M1-B raw metrics, collector capabilities, and daemon events tables", _migrate_v1),
]


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied migration version, or 0 if uninitialized."""
    cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='schema_migrations'")
    if cur.fetchone() is None:
        return 0
    row = conn.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations").fetchone()
    return int(row[0]) if row is not None else 0


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Apply pending migrations atomically and return the resulting schema version."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL,
            description TEXT NOT NULL
        )
        """
    )
    conn.commit()

    current = get_schema_version(conn)
    if current > SCHEMA_VERSION:
        raise DatabaseSchemaError(
            f"Database schema version {current} is newer than supported version {SCHEMA_VERSION}; "
            "refusing unsafe downgrade."
        )

    for version, description, fn in MIGRATIONS:
        if version <= current:
            continue
        try:
            with conn:
                fn(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at, description) VALUES (?, ?, ?)",
                    (version, datetime.now(tz=UTC).isoformat(), description),
                )
            current = version
        except sqlite3.Error as exc:
            raise DatabaseSchemaError(f"Failed applying migration v{version}: {exc}") from exc

    return current
