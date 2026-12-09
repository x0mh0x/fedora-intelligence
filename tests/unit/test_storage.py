"""Tests for SQLite WAL initialization, schema migrations, transactions, and error handling."""

from __future__ import annotations

import os
import sqlite3
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from fedora_intelligence.common.models import CollectorCapability, HostMetricsSnapshot
from fedora_intelligence.daemon.storage import (
    SCHEMA_VERSION,
    DatabaseSchemaError,
    StateRepository,
    StorageError,
)


def test_sqlite_init_wal_permissions_and_migrations(tmp_path: Path) -> None:
    db_path = tmp_path / "data" / "state.db"
    repo = StateRepository(db_path)
    repo.initialize()
    try:
        assert repo.wal_enabled is True
        assert repo.schema_version == SCHEMA_VERSION
        assert repo.current_schema_version() == SCHEMA_VERSION

        dir_mode = stat.S_IMODE(db_path.parent.stat().st_mode)
        file_mode = stat.S_IMODE(db_path.stat().st_mode)
        assert dir_mode == 0o700
        assert file_mode == 0o600
    finally:
        repo.close()

    # Re-opening an already migrated DB is idempotent
    repo2 = StateRepository(db_path)
    repo2.initialize()
    try:
        assert repo2.schema_version == SCHEMA_VERSION
        assert repo2.wal_enabled is True
    finally:
        repo2.close()


def test_sqlite_refuses_newer_schema_version(tmp_path: Path) -> None:
    db_path = tmp_path / "future.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE schema_migrations ("
        "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, description TEXT NOT NULL)"
    )
    conn.execute(
        "INSERT INTO schema_migrations VALUES (?, ?, ?)",
        (SCHEMA_VERSION + 5, datetime.now(tz=UTC).isoformat(), "future version"),
    )
    conn.commit()
    conn.close()

    repo = StateRepository(db_path)
    with pytest.raises(DatabaseSchemaError, match="newer than supported"):
        repo.initialize()


def test_sqlite_metrics_batch_query_and_prune(tmp_path: Path) -> None:
    repo = StateRepository(tmp_path / "state.db")
    repo.initialize()
    try:
        now = datetime.now(tz=UTC)
        old_snap = HostMetricsSnapshot(
            collected_at=now - timedelta(hours=48),
            cpu_usage_percent=12.5,
            load_avg_1m=0.5,
            mem_used_percent=40.0,
            mem_available_bytes=8_000_000_000,
        )
        new_snap = HostMetricsSnapshot(
            collected_at=now,
            cpu_usage_percent=22.5,
            load_avg_1m=1.1,
            mem_used_percent=45.0,
            mem_available_bytes=7_500_000_000,
            psi_cpu_some_avg10=0.42,
        )
        inserted = repo.insert_metrics_batch([old_snap, new_snap])
        assert inserted == 2

        recent = repo.query_metrics_history(limit=10, since_minutes=60)
        assert len(recent) == 1
        assert recent[0].cpu_usage_percent == 22.5
        assert recent[0].psi_cpu_some_avg10 == 0.42

        pruned = repo.prune_metrics_older_than(24)
        assert pruned == 1

        all_remaining = repo.query_metrics_history(limit=10)
        assert len(all_remaining) == 1
    finally:
        repo.close()


def test_sqlite_capabilities_upsert_and_events(tmp_path: Path) -> None:
    repo = StateRepository(tmp_path / "state.db")
    repo.initialize()
    try:
        cap1 = CollectorCapability(
            collector="journal_probe",
            status="degraded",
            reason="no systemd-journal group",
            missing_permissions=["systemd-journal"],
        )
        repo.upsert_capability(cap1)
        cap2 = CollectorCapability(
            collector="journal_probe",
            status="available",
            available_features=["system_journal", "user_journal"],
        )
        repo.upsert_capability(cap2)

        caps = repo.list_capabilities()
        assert len(caps) == 1
        assert caps[0].status == "available"

        event_id = repo.record_event(
            event_type="test.event",
            severity="info",
            summary="recorded",
            payload={"k": "v"},
        )
        assert event_id >= 1
    finally:
        repo.close()


def test_sqlite_transaction_failure_rolls_back(tmp_path: Path) -> None:
    repo = StateRepository(tmp_path / "state.db")
    repo.initialize()
    try:
        assert repo._conn is not None
        # Drop metrics_raw to force a clean SQLite operational error during transaction
        repo._conn.execute("DROP TABLE metrics_raw")
        snap = HostMetricsSnapshot(cpu_usage_percent=10.0)
        with pytest.raises(StorageError, match="Failed inserting metrics batch"):
            repo.insert_metrics_batch([snap])
        assert repo._conn.in_transaction is False
    finally:
        repo.close()


def test_sqlite_corrupt_file_raises_storage_error(tmp_path: Path) -> None:
    db_path = tmp_path / "corrupt.db"
    db_path.write_bytes(b"not a valid sqlite database header at all")
    os.chmod(db_path, 0o600)

    repo = StateRepository(db_path)
    with pytest.raises(StorageError):
        repo.initialize()


def test_sqlite_uninitialized_access_raises(tmp_path: Path) -> None:
    repo = StateRepository(tmp_path / "uninit.db")
    with pytest.raises(StorageError, match="not initialized"):
        repo.query_metrics_history()
    with (
        patch("sqlite3.connect", side_effect=sqlite3.OperationalError("disk full")),
        pytest.raises(StorageError, match="disk full"),
    ):
        repo.initialize()
