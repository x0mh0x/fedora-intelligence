"""M1-B read-only systemd journal capability & visibility probe.

Verifies whether the running unprivileged fi-daemon process (including inside a
hardened systemd --user service) can read system journal entries vs user-session
journal entries via libsystemd (`python3-systemd`).

Degrades gracefully to `status="degraded"` when system journal access is absent;
never escalates privileges or weakens system security.
"""

from __future__ import annotations

import asyncio
import grp
import os
from collections.abc import Callable
from typing import Any

from fedora_intelligence.common.models import (
    CollectorCapability,
    JournalProbeSnapshot,
    utc_now,
)

from .base import BaseCollector


def _resolve_effective_groups() -> list[str]:
    names: list[str] = []
    for gid in sorted(set(os.getgroups())):
        try:
            names.append(grp.getgrgid(gid).gr_name)
        except KeyError:
            names.append(str(gid))
    return names


class JournalProbeCollector(BaseCollector[JournalProbeSnapshot]):
    """Probes sd-journal system and user readability cleanly without root."""

    name = "journal_probe"

    def __init__(
        self,
        *,
        probe_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self._probe_fn = probe_fn or self._default_probe

    async def collect(self) -> tuple[JournalProbeSnapshot | None, CollectorCapability]:
        now = utc_now()
        try:
            data = await asyncio.to_thread(self._probe_fn)
        except Exception as exc:  # noqa: BLE001
            return None, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason=f"Journal probe failed: {exc}",
                unavailable_features=["system_journal", "user_journal"],
                last_checked_at=now,
            )

        sd_available = bool(data.get("sd_journal_available", False))
        sys_readable = bool(data.get("system_journal_readable", False))
        user_readable = bool(data.get("user_journal_readable", False))
        sys_sampled = int(data.get("system_entries_sampled", 0))
        user_sampled = int(data.get("user_entries_sampled", 0))
        boot_id = data.get("boot_id")
        groups = list(data.get("effective_groups", _resolve_effective_groups()))
        uid = int(data.get("effective_uid", os.geteuid()))

        snapshot = JournalProbeSnapshot(
            collected_at=now,
            sd_journal_available=sd_available,
            system_journal_readable=sys_readable,
            user_journal_readable=user_readable,
            system_entries_sampled=sys_sampled,
            user_entries_sampled=user_sampled,
            effective_uid=uid,
            effective_groups=groups,
            boot_id=str(boot_id) if boot_id else None,
        )

        available_features: list[str] = []
        unavailable_features: list[str] = []
        missing_permissions: list[str] = []

        if not sd_available:
            return snapshot, CollectorCapability(
                collector=self.name,
                status="unavailable",
                reason="python3-systemd (systemd.journal) is not available",
                unavailable_features=["system_journal", "user_journal"],
                last_checked_at=now,
            )

        if sys_readable:
            available_features.append("system_journal")
        else:
            unavailable_features.append("system_journal")
            missing_permissions.append("systemd-journal/wheel")

        if user_readable:
            available_features.append("user_journal")
        else:
            unavailable_features.append("user_journal")

        if sys_readable and user_readable:
            return snapshot, CollectorCapability(
                collector=self.name,
                status="available",
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        if user_readable and not sys_readable:
            return snapshot, CollectorCapability(
                collector=self.name,
                status="degraded",
                reason=(
                    "System journal is unreadable for this unprivileged user service; "
                    "gracefully degraded to user-session journal only"
                ),
                missing_permissions=missing_permissions,
                available_features=available_features,
                unavailable_features=unavailable_features,
                last_checked_at=now,
            )

        return snapshot, CollectorCapability(
            collector=self.name,
            status="unavailable",
            reason="Neither system nor user journal entries could be read",
            missing_permissions=missing_permissions,
            available_features=available_features,
            unavailable_features=unavailable_features,
            last_checked_at=now,
        )

    @staticmethod
    def _default_probe() -> dict[str, Any]:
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
            }

        def _sample(flags: int, max_entries: int = 3) -> tuple[bool, int, str | None]:
            reader = sd_journal.Reader(flags=flags)
            try:
                reader.seek_tail()
                count = 0
                boot_id: str | None = None
                for _ in range(max_entries):
                    entry = reader.get_previous()
                    if not entry:
                        break
                    count += 1
                    if boot_id is None and "_BOOT_ID" in entry:
                        boot_id = str(entry["_BOOT_ID"])
                return count > 0, count, boot_id
            finally:
                reader.close()

        sys_flags = getattr(sd_journal, "SYSTEM_ONLY", getattr(sd_journal, "SYSTEM", 0))
        user_flags = getattr(sd_journal, "CURRENT_USER", 0)

        sys_ok, sys_count, sys_boot = _sample(sys_flags)
        user_ok, user_count, user_boot = _sample(user_flags)

        return {
            "sd_journal_available": True,
            "system_journal_readable": sys_ok,
            "user_journal_readable": user_ok,
            "system_entries_sampled": sys_count,
            "user_entries_sampled": user_count,
            "effective_uid": uid,
            "effective_groups": groups,
            "boot_id": sys_boot or user_boot,
        }
