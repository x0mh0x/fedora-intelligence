"""M1-B security hardening tests: journal_scope policy, data_threshold, caching, and config validation."""

from __future__ import annotations

import sys
import types
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from fedora_intelligence.common.config import DaemonConfig, JournalScope
from fedora_intelligence.daemon.collectors.journal_probe_collector import (
    DEFAULT_DATA_THRESHOLD_BYTES,
    JournalProbeCollector,
)


def test_default_config_selects_user_only_and_300s_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("FI_JOURNAL_SCOPE", raising=False)
    monkeypatch.delenv("FI_JOURNAL_PROBE_INTERVAL_SECONDS", raising=False)
    cfg = DaemonConfig.from_env()
    assert cfg.journal_scope == "user_only"
    assert cfg.journal_probe_interval_seconds == 300.0


def test_env_journal_scope_auto_and_interval_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FI_JOURNAL_SCOPE", "auto")
    monkeypatch.setenv("FI_JOURNAL_PROBE_INTERVAL_SECONDS", "45")
    cfg = DaemonConfig.from_env()
    assert cfg.journal_scope == "auto"
    assert cfg.journal_probe_interval_seconds == 45.0


@pytest.mark.parametrize("bad_scope", ["", "all", "system", "wheel", "USER_ONLY", "root"])
def test_invalid_journal_scope_strictly_rejected(
    monkeypatch: pytest.MonkeyPatch, bad_scope: str
) -> None:
    monkeypatch.setenv("FI_JOURNAL_SCOPE", bad_scope)
    with pytest.raises(ValidationError):
        DaemonConfig.from_env()


@pytest.mark.parametrize("bad_interval", ["5", "14.9", "3601", "0", "-10"])
def test_invalid_probe_interval_strictly_rejected(
    monkeypatch: pytest.MonkeyPatch, bad_interval: str
) -> None:
    monkeypatch.delenv("FI_JOURNAL_SCOPE", raising=False)
    monkeypatch.setenv("FI_JOURNAL_PROBE_INTERVAL_SECONDS", bad_interval)
    with pytest.raises(ValidationError):
        DaemonConfig.from_env()


def test_collector_constructor_rejects_invalid_scope_and_interval() -> None:
    with pytest.raises(ValueError, match="Unsupported journal_scope"):
        JournalProbeCollector(journal_scope="invalid")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="journal_probe_interval_seconds"):
        JournalProbeCollector(probe_interval_seconds=5.0)
    with pytest.raises(ValueError, match="journal_probe_interval_seconds"):
        JournalProbeCollector(probe_interval_seconds=4000.0)


@pytest.mark.asyncio
async def test_user_only_never_opens_system_journal_and_sets_data_threshold_before_read() -> None:
    """Prove via spy sd_journal.Reader that user_only NEVER constructs SYSTEM_ONLY
    and ALWAYS sets reader.data_threshold = 256 before seek_tail()/get_previous().
    """
    opened_flags: list[int] = []
    call_sequence: list[tuple[str, Any]] = []

    class _SpyReader:
        def __init__(self, flags: int = 0) -> None:
            opened_flags.append(flags)
            self._flags = flags
            self._data_threshold = 65536
            self._reads = 0
            call_sequence.append(("init", flags))

        @property
        def data_threshold(self) -> int:
            return self._data_threshold

        @data_threshold.setter
        def data_threshold(self, value: int) -> None:
            self._data_threshold = value
            call_sequence.append(("set_data_threshold", value))

        def seek_tail(self) -> None:
            call_sequence.append(("seek_tail", self._flags))

        def get_previous(self) -> dict[str, str]:
            call_sequence.append(("get_previous", self._flags))
            self._reads += 1
            if self._reads <= 2:
                return {"_BOOT_ID": "spy-boot-id", "MESSAGE": "sensitive-secret-never-retained"}
            return {}

        def close(self) -> None:
            call_sequence.append(("close", self._flags))

    fake_journal_mod = types.SimpleNamespace(
        Reader=_SpyReader,
        CURRENT_USER=4,
        SYSTEM_ONLY=2,
        SYSTEM=2,
    )
    fake_systemd_pkg = types.SimpleNamespace(journal=fake_journal_mod)

    with patch.dict(
        sys.modules,
        {"systemd": fake_systemd_pkg, "systemd.journal": fake_journal_mod},
    ):
        collector = JournalProbeCollector(journal_scope="user_only")
        snap, cap = await collector.collect()

    assert snap is not None
    # SYSTEM_ONLY (flag=2) was NEVER opened!
    assert opened_flags == [4]
    assert 2 not in opened_flags

    # Verify strict ordering: set_data_threshold(256) happened BEFORE seek_tail and get_previous
    set_idx = call_sequence.index(("set_data_threshold", DEFAULT_DATA_THRESHOLD_BYTES))
    seek_idx = call_sequence.index(("seek_tail", 4))
    read_idx = call_sequence.index(("get_previous", 4))
    assert set_idx < seek_idx < read_idx

    # Verify snapshot & capability contract
    assert snap.journal_scope == "user_only"
    assert snap.system_journal_policy_disabled is True
    assert snap.system_journal_readable is False
    assert snap.system_entries_sampled == 0
    assert snap.user_journal_readable is True
    assert snap.user_entries_sampled == 2
    assert snap.data_threshold_bytes == 256
    assert snap.boot_id == "spy-boot-id"
    assert "sensitive-secret" not in snap.model_dump_json()

    # Collector remains `available` (not failed/degraded) with explicit policy reason
    assert cap.status == "available"
    assert "disabled by policy" in (cap.reason or "").lower()
    assert cap.available_features == ["user_journal"]
    assert cap.unavailable_features == ["system_journal"]
    assert cap.missing_permissions == []


@pytest.mark.asyncio
async def test_auto_scope_sets_data_threshold_on_both_readers() -> None:
    opened_flags: list[int] = []
    thresholds: list[tuple[int, int]] = []

    class _SpyReader:
        def __init__(self, flags: int = 0) -> None:
            opened_flags.append(flags)
            self._flags = flags
            self._data_threshold = 65536
            self._done = False

        @property
        def data_threshold(self) -> int:
            return self._data_threshold

        @data_threshold.setter
        def data_threshold(self, value: int) -> None:
            self._data_threshold = value
            thresholds.append((self._flags, value))

        def seek_tail(self) -> None:
            pass

        def get_previous(self) -> dict[str, str]:
            if not self._done:
                self._done = True
                return {"_BOOT_ID": "auto-boot"}
            return {}

        def close(self) -> None:
            pass

    fake_journal_mod = types.SimpleNamespace(Reader=_SpyReader, CURRENT_USER=4, SYSTEM_ONLY=2)
    fake_systemd_pkg = types.SimpleNamespace(journal=fake_journal_mod)

    with patch.dict(
        sys.modules,
        {"systemd": fake_systemd_pkg, "systemd.journal": fake_journal_mod},
    ):
        collector = JournalProbeCollector(journal_scope="auto")
        snap, cap = await collector.collect()

    assert snap is not None
    assert opened_flags == [4, 2]
    assert thresholds == [(4, 256), (2, 256)]
    assert snap.system_journal_readable is True
    assert snap.user_journal_readable is True
    assert cap.status == "available"


@pytest.mark.asyncio
async def test_probe_caching_and_expiration() -> None:
    now_t = 1000.0
    probe_calls = 0

    def fake_clock() -> float:
        return now_t

    def counting_probe(_scope: JournalScope, threshold: int) -> dict[str, Any]:
        nonlocal probe_calls
        probe_calls += 1
        return {
            "sd_journal_available": True,
            "system_journal_readable": False,
            "user_journal_readable": True,
            "system_entries_sampled": 0,
            "user_entries_sampled": 3,
            "effective_uid": 1000,
            "effective_groups": ["husain"],
            "boot_id": f"boot-{probe_calls}",
            "data_threshold_bytes": threshold,
            "data_threshold_enforced": True,
        }

    collector = JournalProbeCollector(
        journal_scope="user_only",
        probe_interval_seconds=300.0,
        probe_fn=counting_probe,
        clock_fn=fake_clock,
    )

    # First call executes probe
    snap1, cap1 = await collector.collect()
    assert snap1 is not None
    assert probe_calls == 1
    assert snap1.cached is False
    assert cap1.status == "available"

    # Within 300s interval -> returns cached result without calling probe_fn again
    now_t += 15.0
    snap2, _ = await collector.collect()
    assert snap2 is not None
    assert probe_calls == 1
    assert snap2.cached is True
    assert snap2.boot_id == "boot-1"

    now_t += 284.0  # total elapsed = 299s < 300s
    snap3, _ = await collector.collect()
    assert snap3 is not None
    assert probe_calls == 1
    assert snap3.cached is True

    # Past 300s expiration -> re-probes cleanly
    now_t += 2.0  # total elapsed = 301s >= 300s
    snap4, _ = await collector.collect()
    assert snap4 is not None
    assert probe_calls == 2
    assert snap4.cached is False
    assert snap4.boot_id == "boot-2"

    # Explicit invalidation forces refresh on next call
    collector.invalidate_cache()
    snap5, _ = await collector.collect()
    assert snap5 is not None
    assert probe_calls == 3
    assert snap5.cached is False


@pytest.mark.asyncio
async def test_real_python_systemd_runtime_user_only_and_data_threshold() -> None:
    """Verify real installed Fedora python3-systemd enforces data_threshold=256 under user_only."""
    try:
        from systemd import journal as _  # noqa: F401
    except ImportError:
        pytest.skip("python3-systemd unavailable in this environment")

    collector = JournalProbeCollector(journal_scope="user_only", probe_interval_seconds=300.0)
    snap, cap = await collector.collect()
    assert snap is not None
    assert snap.journal_scope == "user_only"
    assert snap.system_journal_policy_disabled is True
    assert snap.system_journal_readable is False
    assert snap.system_entries_sampled == 0
    assert snap.data_threshold_bytes == 256
    assert "system_journal" in cap.unavailable_features
    assert "disabled by policy" in (cap.reason or "").lower()
