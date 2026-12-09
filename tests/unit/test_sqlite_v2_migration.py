"""Tests for SQLite v1-to-v2 migration, rollback safety, v1 preservation, and v2 persistence."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from fedora_intelligence.common.models import CollectorCapability, HostMetricsSnapshot
from fedora_intelligence.common.models_m1c import ObservationFreshness
from fedora_intelligence.common.models_m1c3 import IncidentRecord, NormalizedObservation
from fedora_intelligence.daemon.storage import (
    SCHEMA_VERSION,
    DatabaseSchemaError,
    StateRepository,
)
from fedora_intelligence.daemon.storage import migrations as mig_mod
from fedora_intelligence.daemon.storage.migrations import apply_migrations, get_schema_version


def _make_obs(
    obs_id: str,
    *,
    domain: str = "hardware",
    feature: str = "cpu_package_temp",
    collected_at: datetime | None = None,
) -> NormalizedObservation:
    ts = collected_at or datetime.now(tz=UTC)
    return NormalizedObservation(
        observation_id=obs_id,
        domain=domain,  # type: ignore[arg-type]
        feature=feature,
        observation_type="metric",
        value=48.5,
        unit="celsius",
        collected_at=ts,
        source_timestamp=ts,
        source_collector=domain,
        availability="available",
        freshness=ObservationFreshness(
            collected_at=ts,
            last_success_at=ts,
            age_seconds=0.0,
            stale=False,
            stale_after_seconds=45.0,
            interval_seconds=15.0,
        ),
        confidence="high",
        provenance="/sys/class/hwmon/hwmon9",
        fingerprint=f"fp_{domain}_{feature}"[:16].ljust(16, "0"),
    )


def _make_incident(
    inc_id: str,
    fingerprint: str,
    *,
    status: str = "active",
    severity: str = "warning",
    resolved_at: datetime | None = None,
    obs_ids: list[str] | None = None,
) -> IncidentRecord:
    now = datetime.now(tz=UTC)
    return IncidentRecord(
        incident_id=inc_id,
        fingerprint=fingerprint,
        rule_id="hw.cpu_temp.warning",
        domain="hardware",
        severity=severity,  # type: ignore[arg-type]
        title="High CPU temperature",
        explanation="Test incident",
        first_seen_at=now - timedelta(minutes=5),
        last_seen_at=now,
        last_evaluated_at=now,
        occurrence_count=2,
        status=status,  # type: ignore[arg-type]
        observation_ids=obs_ids or ["obs_1"],
        provenance="/sys/class/hwmon",
        confidence="high",
        resolved_at=resolved_at,
    )


def test_v1_to_v2_migration_preserves_existing_v1_data_and_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "upgrade.db"

    # 1. Create a genuine v1-only SQLite database with M1-B data.
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    assert apply_migrations(conn, target_version=1) == 1
    assert get_schema_version(conn) == 1
    conn.execute(
        "INSERT INTO metrics_raw (recorded_at, cpu_usage_percent, load_avg_1m) VALUES (?, ?, ?)",
        (datetime.now(tz=UTC).isoformat(), 19.5, 0.7),
    )
    cap_json = CollectorCapability(collector="host_metrics", status="available").model_dump_json()
    conn.execute(
        "INSERT INTO collector_capabilities (collector, status, reason, payload_json, updated_at) "
        "VALUES (?, ?, ?, ?, ?)",
        ("host_metrics", "available", None, cap_json, datetime.now(tz=UTC).isoformat()),
    )
    conn.execute(
        "INSERT INTO daemon_events (created_at, event_type, severity, summary, payload_json) "
        "VALUES (?, ?, ?, ?, ?)",
        (datetime.now(tz=UTC).isoformat(), "daemon.ready", "info", "v1 event", "{}"),
    )
    conn.close()

    # 2. Initialize StateRepository -> migrates v1 -> v2 cleanly without touching v1 rows.
    repo = StateRepository(db_path)
    repo.initialize()
    try:
        assert SCHEMA_VERSION == 2
        assert repo.schema_version == 2
        assert repo.wal_enabled is True

        # Verify all M1-B data survived untouched.
        metrics = repo.query_metrics_history(limit=10)
        assert len(metrics) == 1
        assert metrics[0].cpu_usage_percent == 19.5
        caps = repo.list_capabilities()
        assert len(caps) == 1 and caps[0].collector == "host_metrics"

        # Verify v2 tables and indexes exist.
        assert repo._conn is not None
        tables = {
            r[0] for r in repo._conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert {"observations", "incidents", "incident_observations"} <= tables
        indexes = {
            r[0] for r in repo._conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
        assert {
            "idx_observations_domain_collected",
            "idx_observations_fingerprint",
            "idx_incidents_status_severity",
            "idx_incidents_correlation_key",
            "idx_incident_observations_obs",
        } <= indexes
    finally:
        repo.close()

    # 3. Repeated initialization is 100% idempotent.
    repo2 = StateRepository(db_path)
    repo2.initialize()
    try:
        assert repo2.schema_version == 2
        assert len(repo2.query_metrics_history(limit=10)) == 1
    finally:
        repo2.close()


def test_v2_migration_failure_rolls_back_atomically(tmp_path: Path) -> None:
    db_path = tmp_path / "rollback.db"
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    assert apply_migrations(conn, target_version=1) == 1

    def _broken_v2(c: sqlite3.Connection) -> None:
        c.execute("CREATE TABLE observations (observation_id TEXT PRIMARY KEY)")
        raise sqlite3.OperationalError("simulated disk error mid-migration")

    broken_migrations = [
        mig_mod.MIGRATIONS[0],
        (2, "Simulated broken v2", _broken_v2),
    ]
    with (
        patch.object(mig_mod, "MIGRATIONS", broken_migrations),
        pytest.raises(DatabaseSchemaError, match="Failed applying migration v2"),
    ):
        apply_migrations(conn, target_version=2)

    # Atomic rollback: schema version stays 1 and partial `observations` table does NOT exist!
    assert get_schema_version(conn) == 1
    assert conn.in_transaction is False
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert "observations" not in tables
    conn.close()


def test_invalid_schema_versions_rejected(tmp_path: Path) -> None:
    db_path = tmp_path / "bad_ver.db"
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.execute(
        "CREATE TABLE schema_migrations "
        "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, description TEXT NOT NULL)"
    )
    conn.execute(
        "INSERT INTO schema_migrations VALUES (-1, ?, 'corrupt negative')",
        (datetime.now(tz=UTC).isoformat(),),
    )
    with pytest.raises(DatabaseSchemaError, match="negative schema version"):
        apply_migrations(conn)
    conn.close()


def test_observations_and_incidents_persistence_dedup_and_retention(tmp_path: Path) -> None:
    repo = StateRepository(tmp_path / "v2.db")
    repo.initialize()
    try:
        now = datetime.now(tz=UTC)
        old_obs = _make_obs("obs_old_001", collected_at=now - timedelta(hours=30))
        new_obs = _make_obs("obs_new_001", collected_at=now)
        net_obs = _make_obs("obs_net_001", domain="network", feature="firewall_status", collected_at=now)

        assert repo.insert_observations_batch([old_obs, new_obs, net_obs]) == 3
        assert repo.get_observation_by_id("obs_new_001") is not None
        assert len(repo.query_observations(domain="network")) == 1

        # 24h observation retention prunes 30h-old observation only
        assert repo.prune_observations_older_than(24) == 1
        assert repo.get_observation_by_id("obs_old_001") is None
        assert repo.get_observation_by_id("obs_new_001") is not None

        # Incident upsert & fingerprint deduplication
        inc1 = _make_incident("inc_0001", "fp_unique_0001", status="active", obs_ids=["obs_new_001"])
        inc1_upd = inc1.model_copy(
            update={
                "severity": "critical",
                "occurrence_count": 5,
                "observation_ids": ["obs_new_001", "obs_net_001"],
            }
        )
        old_resolved = _make_incident(
            "inc_old_res",
            "fp_unique_0002",
            status="resolved",
            resolved_at=now - timedelta(days=45),
            obs_ids=["obs_new_001"],
        )
        assert repo.upsert_incidents_batch([inc1, old_resolved]) == 2
        assert repo.upsert_incidents_batch([inc1_upd]) == 1

        # Same fingerprint updates in place (no duplicate row)
        all_inc = repo.query_incidents(limit=20)
        assert len(all_inc) == 2
        fetched = repo.get_incident_by_id("inc_0001")
        assert fetched is not None
        assert fetched.severity == "critical"
        assert fetched.occurrence_count == 5
        assert set(repo.list_incident_observation_ids("inc_0001")) == {"obs_new_001", "obs_net_001"}

        # Active-only query excludes resolved incident
        active = repo.query_incidents(active_only=True, limit=20)
        assert [i.incident_id for i in active] == ["inc_0001"]

        # 30-day resolved incident retention prunes 45-day resolved incident, keeps active incident
        assert repo.prune_resolved_incidents_older_than(30) == 1
        assert repo.get_incident_by_id("inc_old_res") is None
        assert repo.get_incident_by_id("inc_0001") is not None
        assert repo.list_incident_observation_ids("inc_old_res") == []

        # M1-B metrics remain fully operational alongside v2 tables
        assert repo.insert_metrics_batch([HostMetricsSnapshot(cpu_usage_percent=12.0)]) == 1
    finally:
        repo.close()
