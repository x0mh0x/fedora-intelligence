"""Minimal M1-B read-only host baseline collector (OS identity, CPU, RAM, swap, PSI).

Explicitly excludes M1-C hardware intelligence (hwmon thermals, ThinkPad fan/battery,
UPower, TuneD, NVMe SMART). Unavailable metrics remain None — never fabricated.
"""

from __future__ import annotations

import os
from pathlib import Path

from fedora_intelligence.common.models import (
    CollectorCapability,
    HostMetricsSnapshot,
    utc_now,
)

from .base import BaseCollector


class HostMetricsCollector(BaseCollector[HostMetricsSnapshot]):
    """Reads kernel virtual filesystems (/proc) and /etc/os-release unprivileged."""

    name = "host_metrics"

    def __init__(
        self,
        *,
        proc_root: Path = Path("/proc"),
        os_release_path: Path = Path("/etc/os-release"),
    ) -> None:
        self._proc_root = proc_root
        self._os_release_path = os_release_path
        self._prev_cpu_totals: tuple[int, int] | None = None

    async def collect(self) -> tuple[HostMetricsSnapshot | None, CollectorCapability]:
        available_features: list[str] = []
        unavailable_features: list[str] = []

        hostname: str | None = None
        kernel_release: str | None = None
        try:
            uname = os.uname()
            hostname = uname.nodename
            kernel_release = uname.release
            available_features.append("uname")
        except OSError:
            unavailable_features.append("uname")

        os_pretty_name = self._read_os_pretty_name()
        if os_pretty_name is not None:
            available_features.append("os_release")
        else:
            unavailable_features.append("os_release")

        uptime_seconds = self._read_uptime()
        if uptime_seconds is not None:
            available_features.append("uptime")
        else:
            unavailable_features.append("uptime")

        cpu_usage_percent = self._read_cpu_usage_percent()
        if cpu_usage_percent is not None:
            available_features.append("cpu_usage")
        else:
            # First sample establishes baseline for delta calculation
            if self._prev_cpu_totals is not None:
                available_features.append("cpu_stat_baseline")
            else:
                unavailable_features.append("cpu_usage")

        load_1m, load_5m, load_15m = self._read_loadavg()
        if load_1m is not None:
            available_features.append("loadavg")
        else:
            unavailable_features.append("loadavg")

        mem_total, mem_avail, mem_used_pct, swap_total, swap_used = self._read_meminfo()
        if mem_total is not None:
            available_features.append("meminfo")
        else:
            unavailable_features.append("meminfo")

        psi_cpu = self._read_psi_some_avg10("cpu")
        psi_mem = self._read_psi_some_avg10("memory")
        psi_io = self._read_psi_some_avg10("io")
        if any(v is not None for v in (psi_cpu, psi_mem, psi_io)):
            available_features.append("psi")
        else:
            unavailable_features.append("psi")

        now = utc_now()
        if not available_features or (mem_total is None and load_1m is None and uptime_seconds is None):
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="Unable to read core /proc host telemetry files",
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        snapshot = HostMetricsSnapshot(
            collected_at=now,
            hostname=hostname,
            os_pretty_name=os_pretty_name,
            kernel_release=kernel_release,
            uptime_seconds=uptime_seconds,
            cpu_usage_percent=cpu_usage_percent,
            load_avg_1m=load_1m,
            load_avg_5m=load_5m,
            load_avg_15m=load_15m,
            mem_total_bytes=mem_total,
            mem_available_bytes=mem_avail,
            mem_used_percent=mem_used_pct,
            swap_total_bytes=swap_total,
            swap_used_bytes=swap_used,
            psi_cpu_some_avg10=psi_cpu,
            psi_memory_some_avg10=psi_mem,
            psi_io_some_avg10=psi_io,
        )

        status: str = "available" if not unavailable_features else "degraded"
        reason = (
            None
            if status == "available"
            else f"Unavailable optional host metrics: {', '.join(unavailable_features)}"
        )
        capability = CollectorCapability(
            collector=self.name,
            status="available" if status == "available" else "degraded",
            reason=reason,
            available_features=available_features,
            unavailable_features=unavailable_features,
            last_checked_at=now,
        )
        return snapshot, capability

    def _read_os_pretty_name(self) -> str | None:
        try:
            for line in self._os_release_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
        except OSError:
            return None
        return None

    def _read_uptime(self) -> float | None:
        try:
            raw = (self._proc_root / "uptime").read_text(encoding="utf-8").split()
            return round(float(raw[0]), 2) if raw else None
        except (OSError, ValueError, IndexError):
            return None

    def _read_loadavg(self) -> tuple[float | None, float | None, float | None]:
        try:
            parts = (self._proc_root / "loadavg").read_text(encoding="utf-8").split()
            return float(parts[0]), float(parts[1]), float(parts[2])
        except (OSError, ValueError, IndexError):
            return None, None, None

    def _read_cpu_usage_percent(self) -> float | None:
        try:
            first_line = (self._proc_root / "stat").read_text(encoding="utf-8").splitlines()[0]
            parts = first_line.split()
            if not parts or parts[0] != "cpu":
                return None
            values = [int(x) for x in parts[1:]]
            idle = values[3] + (values[4] if len(values) > 4 else 0)
            total = sum(values)
        except (OSError, ValueError, IndexError):
            return None

        prev = self._prev_cpu_totals
        self._prev_cpu_totals = (total, idle)
        if prev is None:
            return None
        delta_total = total - prev[0]
        delta_idle = idle - prev[1]
        if delta_total <= 0:
            return None
        busy = max(0.0, min(100.0, (1.0 - (delta_idle / delta_total)) * 100.0))
        return round(busy, 2)

    def _read_meminfo(
        self,
    ) -> tuple[int | None, int | None, float | None, int | None, int | None]:
        try:
            values_kb: dict[str, int] = {}
            for line in (self._proc_root / "meminfo").read_text(encoding="utf-8").splitlines():
                if ":" not in line:
                    continue
                key, rest = line.split(":", 1)
                tokens = rest.strip().split()
                if tokens:
                    values_kb[key.strip()] = int(tokens[0])
            mem_total = values_kb.get("MemTotal")
            mem_avail = values_kb.get("MemAvailable")
            swap_total = values_kb.get("SwapTotal")
            swap_free = values_kb.get("SwapFree")
            if mem_total is None:
                return None, None, None, None, None
            mem_total_b = mem_total * 1024
            mem_avail_b = mem_avail * 1024 if mem_avail is not None else None
            mem_used_pct: float | None = None
            if mem_total_b > 0 and mem_avail_b is not None:
                used = max(0, mem_total_b - mem_avail_b)
                mem_used_pct = round((used / mem_total_b) * 100.0, 2)
            swap_total_b = swap_total * 1024 if swap_total is not None else None
            swap_used_b = (
                max(0, (swap_total - swap_free) * 1024)
                if swap_total is not None and swap_free is not None
                else None
            )
            return mem_total_b, mem_avail_b, mem_used_pct, swap_total_b, swap_used_b
        except (OSError, ValueError):
            return None, None, None, None, None

    def _read_psi_some_avg10(self, resource: str) -> float | None:
        try:
            for line in (self._proc_root / "pressure" / resource).read_text(encoding="utf-8").splitlines():
                if line.startswith("some "):
                    for token in line.split()[1:]:
                        if token.startswith("avg10="):
                            return round(float(token.split("=", 1)[1]), 2)
        except (OSError, ValueError):
            return None
        return None
