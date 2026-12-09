"""Runtime configuration for fi-daemon (XDG-compliant, unprivileged user defaults)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

JournalScope = Literal["user_only", "auto"]


def default_runtime_dir() -> Path:
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR")
    if xdg_runtime:
        return Path(xdg_runtime) / "fedora-intelligence"
    return Path(f"/run/user/{os.getuid()}") / "fedora-intelligence"


def default_data_dir() -> Path:
    xdg_data = os.environ.get("XDG_DATA_HOME")
    if xdg_data:
        return Path(xdg_data) / "fedora-intelligence"
    return Path.home() / ".local" / "share" / "fedora-intelligence"


class DaemonConfig(BaseModel):
    """Immutable, strictly validated runtime configuration for fi-daemon."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    socket_path: Path = Field(default_factory=lambda: default_runtime_dir() / "daemon.sock")
    db_path: Path = Field(default_factory=lambda: default_data_dir() / "state.db")
    sample_interval_seconds: float = Field(default=15.0, ge=1.0, le=300.0)
    flush_interval_seconds: float = Field(default=60.0, ge=5.0, le=600.0)
    raw_retention_hours: int = Field(default=24, ge=1, le=168)
    ipc_read_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)
    ipc_max_request_bytes: int = Field(default=8192, ge=1024, le=65536)
    enable_dbus: bool = Field(default=True)
    log_level: str = Field(default="INFO", pattern="^(DEBUG|INFO|WARNING|ERROR)$")
    journal_scope: JournalScope = Field(default="user_only")
    journal_probe_interval_seconds: float = Field(default=300.0, ge=15.0, le=3600.0)
    enable_domain_collectors: bool = Field(default=False)
    observation_retention_hours: int = Field(default=24, ge=1, le=720)
    resolved_incident_retention_days: int = Field(default=30, ge=1, le=365)
    enable_psi_thresholds: bool = Field(default=False)

    @classmethod
    def from_env(cls) -> DaemonConfig:
        """Build configuration with optional FI_* environment overrides."""
        kwargs: dict[str, object] = {}
        if raw_sock := os.environ.get("FI_SOCKET_PATH"):
            kwargs["socket_path"] = Path(raw_sock)
        if raw_db := os.environ.get("FI_DB_PATH"):
            kwargs["db_path"] = Path(raw_db)
        if raw_sample := os.environ.get("FI_SAMPLE_INTERVAL_SECONDS"):
            kwargs["sample_interval_seconds"] = float(raw_sample)
        if raw_flush := os.environ.get("FI_FLUSH_INTERVAL_SECONDS"):
            kwargs["flush_interval_seconds"] = float(raw_flush)
        if raw_dbus := os.environ.get("FI_ENABLE_DBUS"):
            kwargs["enable_dbus"] = raw_dbus.strip().lower() not in {"0", "false", "no"}
        if raw_level := os.environ.get("FI_LOG_LEVEL"):
            kwargs["log_level"] = raw_level.strip().upper()
        if "FI_JOURNAL_SCOPE" in os.environ:
            # Strict validation: never silently coerce unsupported values to a fallback policy.
            kwargs["journal_scope"] = os.environ["FI_JOURNAL_SCOPE"].strip()
        if raw_jrn_interval := os.environ.get("FI_JOURNAL_PROBE_INTERVAL_SECONDS"):
            kwargs["journal_probe_interval_seconds"] = float(raw_jrn_interval)
        if raw_domains := os.environ.get("FI_ENABLE_DOMAIN_COLLECTORS"):
            kwargs["enable_domain_collectors"] = raw_domains.strip().lower() in {"1", "true", "yes"}
        if raw_obs_ret := os.environ.get("FI_OBSERVATION_RETENTION_HOURS"):
            kwargs["observation_retention_hours"] = int(raw_obs_ret)
        if raw_inc_ret := os.environ.get("FI_RESOLVED_INCIDENT_RETENTION_DAYS"):
            kwargs["resolved_incident_retention_days"] = int(raw_inc_ret)
        return cls.model_validate(kwargs)
