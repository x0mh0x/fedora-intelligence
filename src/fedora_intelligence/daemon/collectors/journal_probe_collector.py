"""M1-B read-only systemd journal capability & visibility probe (hardened).

Security & data-minimization properties:
- Defaults to `journal_scope="user_only"`: reads ONLY the current user's journal
  and NEVER opens SYSTEM_ONLY journal files.
- Optional `journal_scope="auto"`: detects system journal readability without
  privilege escalation and degrades gracefully when unavailable.
- Enforces `reader.data_threshold = 256` before reading entries and verifies
  the runtime actually honors the property (never silently pretending).
- Extracts ONLY minimal capability metadata (entry count and `_BOOT_ID`);
  never retains or forwards `MESSAGE` payloads.
- Caches capability probe results for `probe_interval_seconds` (default 300s,
  bounds 15..3600s) to avoid reopening large journal files every 15s tick.
- Permission guidance references `systemd-journal` (never `wheel`).
"""

from __future__ import annotations

import asyncio
import grp
import logging
import os
import time
from collections.abc import Callable
from typing import Any

from fedora_intelligence.common.config import JournalScope
from fedora_intelligence.common.models import (
    CollectorCapability,
    JournalProbeSnapshot,
    utc_now,
)

from .base import BaseCollector

logger = logging.getLogger(__name__)

DEFAULT_DATA_THRESHOLD_BYTES = 256
DEFAULT_PROBE_INTERVAL_SECONDS = 300.0
MIN_PROBE_INTERVAL_SECONDS = 15.0
MAX_PROBE_INTERVAL_SECONDS = 3600.0
_VALID_SCOPES: frozenset[str] = frozenset({"user_only", "auto"})


def _resolve_effective_groups() -> list[str]:
    names: list[str] = []
    for gid in sorted(set(os.getgroups())):
        try:
            names.append(grp.getgrgid(gid).gr_name)
        except KeyError:
            names.append(str(gid))
    return names


class JournalProbeCollector(BaseCollector[JournalProbeSnapshot]):
    """Probes sd-journal readability with strict scope, payload cap, and caching."""

    name = "journal_probe"

    def __init__(
        self,
        *,
        journal_scope: JournalScope = "user_only",
        probe_interval_seconds: float = DEFAULT_PROBE_INTERVAL_SECONDS,
        data_threshold_bytes: int = DEFAULT_DATA_THRESHOLD_BYTES,
        probe_fn: Callable[[JournalScope, int], dict[str, Any]] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        if journal_scope not in _VALID_SCOPES:
            raise ValueError(
                f"Unsupported journal_scope {journal_scope!r}; expected 'user_only' or 'auto'"
            )
        if not (MIN_PROBE_INTERVAL_SECONDS <= probe_interval_seconds <= MAX_PROBE_INTERVAL_SECONDS):
            raise ValueError(
                f"journal_probe_interval_seconds must be between {MIN_PROBE_INTERVAL_SECONDS} "
                f"and {MAX_PROBE_INTERVAL_SECONDS}, got {probe_interval_seconds}"
            )
        if data_threshold_bytes <= 0:
            raise ValueError("data_threshold_bytes must be positive")

        self._journal_scope: JournalScope = journal_scope
        self._probe_interval_seconds = float(probe_interval_seconds)
        self._data_threshold_bytes = int(data_threshold_bytes)
        self._probe_fn = probe_fn or self._default_probe
        self._clock_fn = clock_fn or time.monotonic

        self._cached_result: tuple[JournalProbeSnapshot, CollectorCapability] | None = None
        self._cached_at: float | None = None

    @property
    def journal_scope(self) -> JournalScope:
        return self._journal_scope

    @property
    def probe_interval_seconds(self) -> float:
        return self._probe_interval_seconds

    @property
    def data_threshold_bytes(self) -> int:
        return self._data_threshold_bytes

    def invalidate_cache(self) -> None:
        """Force the next collect() call to re-run the underlying journal probe."""
        self._cached_result = None
        self._cached_at = None

    async def collect(
        self, *, force_refresh: bool = False
    ) -> tuple[JournalProbeSnapshot | None, CollectorCapability]:
        now_mono = self._clock_fn()
        if (
            not force_refresh
            and self._cached_result is not None
            and self._cached_at is not None
            and (now_mono - self._cached_at) < self._probe_interval_seconds
        ):
            cached_snap, cached_cap = self._cached_result
            return cached_snap.model_copy(update={"cached": True}), cached_cap

        now = utc_now()
        try:
            data = await asyncio.to_thread(
                self._probe_fn,
                self._journal_scope,
                self._data_threshold_bytes,
            )
        except Exception as exc:  # noqa: BLE001
            # Do NOT cache transient probe exceptions so recovery succeeds on next cycle.
            self.invalidate_cache()
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason=f"Journal probe failed: {exc}",
                unavailable_features=["system_journal", "user_journal"],
                last_checked_at=now,
            )

        policy_disabled = self._journal_scope == "user_only"
        sd_available = bool(data.get("sd_journal_available", False))
        sys_readable = False if policy_disabled else bool(data.get("system_journal_readable", False))
        user_readable = bool(data.get("user_journal_readable", False))
        sys_sampled = 0 if policy_disabled else int(data.get("system_entries_sampled", 0))
        user_sampled = int(data.get("user_entries_sampled", 0))
        boot_id = data.get("boot_id")
        groups = list(data.get("effective_groups", _resolve_effective_groups()))
        uid = int(data.get("effective_uid", os.geteuid()))
        applied_threshold = data.get("data_threshold_bytes")
        if applied_threshold is not None:
            applied_threshold = int(applied_threshold)

        snapshot = JournalProbeSnapshot(
            collected_at=now,
            journal_scope=self._journal_scope,
            system_journal_policy_disabled=policy_disabled,
            data_threshold_bytes=applied_threshold,
            cached=False,
            sd_journal_available=sd_available,
            system_journal_readable=sys_readable,
            user_journal_readable=user_readable,
            system_entries_sampled=sys_sampled,
            user_entries_sampled=user_sampled,
            effective_uid=uid,
            effective_groups=groups,
            boot_id=str(boot_id) if boot_id else None,
        )

        capability = self._build_capability(
            now=now,
            policy_disabled=policy_disabled,
            sd_available=sd_available,
            sys_readable=sys_readable,
            user_readable=user_readable,
            threshold_enforced=bool(data.get("data_threshold_enforced", True)),
        )

        self._cached_result = (snapshot, capability)
        self._cached_at = now_mono
        return snapshot, capability

    def _build_capability(
        self,
        *,
        now: Any,
        policy_disabled: bool,
        sd_available: bool,
        sys_readable: bool,
        user_readable: bool,
        threshold_enforced: bool,
    ) -> CollectorCapability:
        if not sd_available:
            return CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="python3-systemd (systemd.journal) is not available",
                unavailable_features=["system_journal", "user_journal"],
                last_checked_at=now,
            )

        available_features: list[str] = []
        unavailable_features: list[str] = []
        missing_permissions: list[str] = []

        if user_readable:
            available_features.append("user_journal")
        else:
            unavailable_features.append("user_journal")

        threshold_note = (
            ""
            if threshold_enforced
            else " (warning: libsystemd data_threshold property not enforced by runtime)"
        )

        if policy_disabled:
            unavailable_features.append("system_journal")
            if user_readable:
                return CollectorCapability(
                    collector=self.name,
                    status="available",
                    reason=(
                        "System journal disabled by policy (journal_scope=user_only)"
                        f"{threshold_note}"
                    ),
                    missing_permissions=[],
                    available_features=available_features,
                    unavailable_features=unavailable_features,
                    last_checked_at=now,
                )
            return CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason=(
                    "User journal entries could not be read; system journal disabled by policy "
                    f"(journal_scope=user_only){threshold_note}"
                ),
                missing_permissions=[],
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        # journal_scope == "auto"
        if sys_readable:
            available_features.insert(0, "system_journal")
        else:
            unavailable_features.insert(0, "system_journal")
            missing_permissions.append("systemd-journal")

        if sys_readable and user_readable:
            return CollectorCapability(
                collector=self.name,
                status="available",
                reason=threshold_note.strip() or None,
                missing_permissions=[],
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        if user_readable and not sys_readable:
            return CollectorCapability(
                collector=self.name,
                status="degraded",
                reason=(
                    "System journal is unreadable for this unprivileged user service; "
                    "gracefully degraded to user-session journal only "
                    "(narrower conventional group: systemd-journal)"
                    f"{threshold_note}"
                ),
                missing_permissions=missing_permissions,
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        return CollectorCapability(
            collector=self.name,
            status="unavailable",
            reason=f"Neither system nor user journal entries could be read{threshold_note}",
            missing_permissions=missing_permissions,
            available_features=available_features,
            unavailable_features=unavailable_features,
            last_checked_at=now,
        )

    @staticmethod
    def _default_probe(scope: JournalScope, data_threshold: int) -> dict[str, Any]:
        uid = os.geteuid()
        groups = _resolve_effective_groups()
        try:
            from systemd import journal as sd_journal
        except ImportError:
            return {
                "sd_journal_available": False,
                "system_journal_readable": False,
                "user_journal_readable": False,
                "system_entries_sampled": 0,
                "user_entries_sampled": 0,
                "effective_uid": uid,
                "effective_groups": groups,
                "boot_id": None,
                "data_threshold_bytes": None,
                "data_threshold_enforced": False,
            }

        def _sample(flags: int, max_entries: int = 3) -> tuple[bool, int, str | None, bool, int | None]:
            reader = sd_journal.Reader(flags=flags)
            threshold_enforced = False
            applied_threshold: int | None = None
            try:
                if hasattr(reader, "data_threshold"):
                    reader.data_threshold = data_threshold
                    actual = int(reader.data_threshold)
                    applied_threshold = actual
                    threshold_enforced = actual == data_threshold
                else:
                    logger.warning(
                        "systemd.journal.Reader lacks data_threshold attribute; payload cap unavailable"
                    )

                reader.seek_tail()
                count = 0
                boot_id: str | None = None
                for _ in range(max_entries):
                    entry = reader.get_previous()
                    if not entry:
                        break
                    count += 1
                    # Retain ONLY _BOOT_ID metadata; never retain MESSAGE or arbitrary payloads.
                    if boot_id is None and "_BOOT_ID" in entry:
                        boot_id = str(entry["_BOOT_ID"])
                return count > 0, count, boot_id, threshold_enforced, applied_threshold
            finally:
                reader.close()

        user_flags = getattr(sd_journal, "CURRENT_USER", 0)
        user_ok, user_count, user_boot, user_thr_ok, user_thr_val = _sample(user_flags)

        if scope == "user_only":
            # Strictly never open SYSTEM_ONLY journal files under user_only policy.
            return {
                "sd_journal_available": True,
                "system_journal_readable": False,
                "user_journal_readable": user_ok,
                "system_entries_sampled": 0,
                "user_entries_sampled": user_count,
                "effective_uid": uid,
                "effective_groups": groups,
                "boot_id": user_boot,
                "data_threshold_bytes": user_thr_val,
                "data_threshold_enforced": user_thr_ok,
            }

        sys_flags = getattr(sd_journal, "SYSTEM_ONLY", getattr(sd_journal, "SYSTEM", 0))
        sys_ok, sys_count, sys_boot, sys_thr_ok, sys_thr_val = _sample(sys_flags)

        return {
            "sd_journal_available": True,
            "system_journal_readable": sys_ok,
            "user_journal_readable": user_ok,
            "system_entries_sampled": sys_count,
            "user_entries_sampled": user_count,
            "effective_uid": uid,
            "effective_groups": groups,
            "boot_id": sys_boot or user_boot,
            "data_threshold_bytes": sys_thr_val if sys_thr_val is not None else user_thr_val,
            "data_threshold_enforced": sys_thr_ok and user_thr_ok,
        }
