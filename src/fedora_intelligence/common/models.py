"""Canonical versioned (v1) Pydantic schemas shared across fi-daemon, D-Bus, and AF_UNIX IPC.

Strict structural validation (`extra="forbid"`) is enforced on every boundary.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

API_VERSION: Literal["v1"] = "v1"
AUTONOMY_MODE: Literal["read_only"] = "read_only"
STAGE_LABEL: Literal["M1-B"] = "M1-B"

CollectorStatus = Literal["available", "degraded", "unavailable"]


def utc_now() -> datetime:
    return datetime.now(tz=UTC)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PeerIdentity(StrictModel):
    """Kernel-verified AF_UNIX peer credentials obtained via SO_PEERCRED."""

    pid: int = Field(ge=0)
    uid: int = Field(ge=0)
    gid: int = Field(ge=0)
    comm: str | None = Field(default=None, max_length=64)


class CollectorCapability(StrictModel):
    """Explicit capability and degradation report emitted by every collector."""

    collector: str = Field(min_length=1, max_length=64)
    status: CollectorStatus
    reason: str | None = Field(default=None, max_length=256)
    missing_permissions: list[str] = Field(default_factory=list)
    available_features: list[str] = Field(default_factory=list)
    unavailable_features: list[str] = Field(default_factory=list)
    last_checked_at: datetime = Field(default_factory=utc_now)


class HostMetricsSnapshot(StrictModel):
    """Minimal M1-B read-only host baseline telemetry (unavailable values remain None)."""

    collected_at: datetime = Field(default_factory=utc_now)
    hostname: str | None = None
    os_pretty_name: str | None = None
    kernel_release: str | None = None
    uptime_seconds: float | None = Field(default=None, ge=0.0)
    cpu_usage_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    load_avg_1m: float | None = Field(default=None, ge=0.0)
    load_avg_5m: float | None = Field(default=None, ge=0.0)
    load_avg_15m: float | None = Field(default=None, ge=0.0)
    mem_total_bytes: int | None = Field(default=None, ge=0)
    mem_available_bytes: int | None = Field(default=None, ge=0)
    mem_used_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    swap_total_bytes: int | None = Field(default=None, ge=0)
    swap_used_bytes: int | None = Field(default=None, ge=0)
    psi_cpu_some_avg10: float | None = Field(default=None, ge=0.0, le=100.0)
    psi_memory_some_avg10: float | None = Field(default=None, ge=0.0, le=100.0)
    psi_io_some_avg10: float | None = Field(default=None, ge=0.0, le=100.0)


class SystemdProbeSnapshot(StrictModel):
    """Minimal M1-B systemd availability & top-level state probe (not full unit monitoring)."""

    collected_at: datetime = Field(default_factory=utc_now)
    system_bus_reachable: bool
    user_bus_reachable: bool
    system_state: str | None = None
    failed_system_units_count: int | None = Field(default=None, ge=0)
    failed_user_units_count: int | None = Field(default=None, ge=0)
    hermes_gateway_active_state: str | None = None
    hermes_gateway_sub_state: str | None = None


class JournalProbeSnapshot(StrictModel):
    """M1-B unprivileged systemd user-service journal visibility & degradation probe."""

    collected_at: datetime = Field(default_factory=utc_now)
    journal_scope: Literal["user_only", "auto"] = "user_only"
    system_journal_policy_disabled: bool = False
    data_threshold_bytes: int | None = Field(default=None, ge=0)
    cached: bool = False
    sd_journal_available: bool
    system_journal_readable: bool
    user_journal_readable: bool
    system_entries_sampled: int = Field(ge=0)
    user_entries_sampled: int = Field(ge=0)
    effective_uid: int = Field(ge=0)
    effective_groups: list[str] = Field(default_factory=list)
    boot_id: str | None = None


class PersistedMetricPoint(StrictModel):
    """One persisted raw host metric row from SQLite."""

    id: int
    recorded_at: datetime
    cpu_usage_percent: float | None = None
    load_avg_1m: float | None = None
    mem_used_percent: float | None = None
    mem_available_bytes: int | None = None
    psi_cpu_some_avg10: float | None = None
    psi_memory_some_avg10: float | None = None
    psi_io_some_avg10: float | None = None


class MetricsHistoryQuery(StrictModel):
    """Validated query parameters for GET /v1/metrics/history."""

    limit: int = Field(default=60, ge=1, le=500)
    since_minutes: int | None = Field(default=None, ge=1, le=1440)


class DaemonStatusResponse(StrictModel):
    """Canonical daemon health and operational metadata."""

    api_version: Literal["v1"] = API_VERSION
    daemon_version: str
    stage: Literal["M1-B"] = STAGE_LABEL
    mode: Literal["read_only"] = AUTONOMY_MODE
    status: Literal["healthy", "degraded", "starting"]
    pid: int = Field(ge=1)
    uid: int = Field(ge=0)
    started_at: datetime
    uptime_seconds: float = Field(ge=0.0)
    db_schema_version: int = Field(ge=1)
    db_wal_mode: bool
    dbus_registered: bool
    socket_path: str
    buffered_metrics_count: int = Field(ge=0)
    collectors_summary: dict[str, CollectorStatus]


class CapabilitiesResponse(StrictModel):
    """Canonical collector capability & degradation listing."""

    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    collectors: list[CollectorCapability]


class OverviewResponse(StrictModel):
    """Canonical M1-B overview snapshot combining daemon health and initial read-only probes."""

    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    daemon: DaemonStatusResponse
    host_metrics: HostMetricsSnapshot | None = None
    systemd_probe: SystemdProbeSnapshot | None = None
    journal_probe: JournalProbeSnapshot | None = None
    capabilities: list[CollectorCapability]


class MetricsHistoryResponse(StrictModel):
    """Canonical persisted metrics history response."""

    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    count: int = Field(ge=0)
    items: list[PersistedMetricPoint]


class JournalProbeResponse(StrictModel):
    """Canonical journal capability probe response."""

    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    probe: JournalProbeSnapshot | None = None
    capability: CollectorCapability


class ErrorResponse(StrictModel):
    """Structured IPC error envelope."""

    api_version: Literal["v1"] = API_VERSION
    error_code: str
    message: str
    details: dict[str, Any] | None = None
