"""Unit tests for M1-C2 SecurityCollector: SELinux, restricted audit/AVC, kernel posture."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from fedora_intelligence.daemon.collectors.dbus_client import (
    DbusBusKind,
    DbusCallResult,
    ReadOnlyDbusClient,
)
from fedora_intelligence.daemon.collectors.security_collector import SecurityCollector


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_security_fixture(root: Path, *, enforce: str = "1") -> dict[str, Path]:
    selinux_fs = root / "selinuxfs"
    _write(selinux_fs / "enforce", f"{enforce}\n")
    _write(selinux_fs / "policyvers", "35\n")

    selinux_cfg = root / "selinux_config"
    _write(selinux_cfg, "SELINUX=enforcing\nSELINUXTYPE=targeted\n")

    lockdown = root / "lockdown"
    _write(lockdown, "none [integrity] confidentiality\n")

    proc_sys_kernel = root / "proc_sys_kernel"
    _write(proc_sys_kernel / "kptr_restrict", "0\n")
    _write(proc_sys_kernel / "yama" / "ptrace_scope", "0\n")
    _write(proc_sys_kernel / "unprivileged_bpf_disabled", "2\n")

    mounts = root / "mounts"
    _write(
        mounts,
        "\n".join(
            [
                "selinuxfs /sys/fs/selinux selinuxfs rw,nosuid,noexec,relatime 0 0",
                "securityfs /sys/kernel/security securityfs rw,nosuid,nodev,noexec,relatime 0 0",
                "efivarfs /sys/firmware/efi/efivars efivarfs rw 0 0",
            ]
        )
        + "\n",
    )

    proc_net = root / "proc_net"
    _write(
        proc_net / "tcp",
        "\n".join(
            [
                "  sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode",
                "   0: 00000000:23A0 00000000:0000 0A 00:00 00:00 00000000 1000 0 60001 1",
                "   1: 00000000:0016 00000000:0000 0A 00:00 00:00 00000000    0 0 60002 1",
            ]
        )
        + "\n",
    )
    _write(proc_net / "tcp6", "  sl local_address rem_address st tx rx tr tm ret uid timeout inode\n")
    _write(proc_net / "udp", "  sl local_address rem_address st tx rx tr tm ret uid timeout inode\n")
    _write(proc_net / "udp6", "  sl local_address rem_address st tx rx tr tm ret uid timeout inode\n")

    proc_root = root / "proc"
    _write(proc_root / "26689" / "comm", "hermes\n")
    _write(
        proc_root / "26689" / "cgroup",
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/hermes-gateway.service\n",
    )
    fd_dir = proc_root / "26689" / "fd"
    fd_dir.mkdir(parents=True, exist_ok=True)
    os.symlink("socket:[60001]", fd_dir / "10")

    return {
        "selinux_fs": selinux_fs,
        "selinux_cfg": selinux_cfg,
        "lockdown": lockdown,
        "proc_sys_kernel": proc_sys_kernel,
        "mounts": mounts,
        "proc_net": proc_net,
        "proc_root": proc_root,
    }


def _make_security_dbus(audit_active: str = "active") -> ReadOnlyDbusClient:
    async def _transport(
        _bus: DbusBusKind,
        service: str,
        _path: str,
        _iface: str,
        member: str,
        _sig: str,
        _body: list[Any],
        _timeout: float,
    ) -> DbusCallResult:
        if service == "org.freedesktop.systemd1" and member == "ListUnitsByNames":
            return DbusCallResult(
                ok=True,
                value=[
                    [
                        "auditd.service",
                        "Security Audit Logging Service",
                        "loaded",
                        audit_active,
                        "running" if audit_active == "active" else "dead",
                        "",
                        "/org/freedesktop/systemd1/unit/auditd_2eservice",
                        0,
                        "",
                        "/",
                    ]
                ],
            )
        if service == "org.fedoraproject.FirewallD1" and member == "getActiveZones":
            return DbusCallResult(
                ok=True,
                value={"FedoraWorkstation": {"interfaces": ["wlp4s0"], "sources": []}},
            )
        if service == "org.fedoraproject.FirewallD1" and member == "getZoneSettings2":
            return DbusCallResult(
                ok=True,
                value={
                    "target": "default",
                    "services": ["ssh"],
                    "ports": [["1025-65535", "tcp"]],
                },
            )
        return DbusCallResult(ok=False, availability="unsupported")

    return ReadOnlyDbusClient(transport_fn=_transport)


@pytest.mark.asyncio
async def test_security_collector_selinux_enforcing_and_permission_limited_audit(tmp_path: Path) -> None:
    paths = _build_security_fixture(tmp_path, enforce="1")
    collector = SecurityCollector(
        dbus_client=_make_security_dbus("active"),
        selinux_fs_root=paths["selinux_fs"],
        selinux_config_path=paths["selinux_cfg"],
        lockdown_path=paths["lockdown"],
        proc_sys_kernel_root=paths["proc_sys_kernel"],
        mounts_path=paths["mounts"],
        proc_net_root=paths["proc_net"],
        proc_root=paths["proc_root"],
        current_uid=1000,
    )

    assert collector.journal_scope == "user_only"

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"

    # SELinux enforcing + targeted
    assert snap.selinux.availability == "available"
    assert snap.selinux.enabled is True
    assert snap.selinux.mode == "enforcing"
    assert snap.selinux.configured_mode == "enforcing"
    assert snap.selinux.policy_type == "targeted"
    assert snap.selinux.policy_version == 35
    assert snap.selinux.selinuxfs_mounted is True

    # Audit service vs AVC visibility strictly separated; count is None (NEVER fabricated as 0!)
    assert snap.audit.journal_scope == "user_only"
    assert snap.audit.audit_service_availability == "available"
    assert snap.audit.audit_service_active_state == "active"
    assert snap.audit.audit_record_visibility == "permission_limited"
    assert snap.audit.avc_record_count is None
    assert snap.audit.last_visible_record_at is None
    assert snap.features["audit_avc_visibility"].availability == "permission_limited"

    # Kernel security posture
    assert snap.kernel_posture.lockdown_availability == "available"
    assert snap.kernel_posture.lockdown_mode == "integrity"
    assert snap.kernel_posture.kptr_restrict == 0
    assert snap.kernel_posture.yama_ptrace_scope == 0
    assert snap.kernel_posture.unprivileged_bpf_disabled == 2
    assert set(snap.kernel_posture.security_mounts) == {"efivarfs", "securityfs", "selinuxfs"}

    # Listener summary: Hermes 9120 is known_expected (not unidentified wildcard!)
    assert snap.listener_summary.total_listeners == 2
    assert snap.listener_summary.known_expected_count == 1
    assert snap.listener_summary.unidentified_wildcard_count == 0
    assert snap.listener_summary.permission_limited_attribution_count == 1


@pytest.mark.asyncio
async def test_security_collector_selinux_disabled_and_unavailable(tmp_path: Path) -> None:
    cfg = tmp_path / "selinux_config"
    _write(cfg, "SELINUX=disabled\nSELINUXTYPE=targeted\n")
    lockdown = tmp_path / "lockdown"
    _write(lockdown, "[none] integrity confidentiality\n")

    collector = SecurityCollector(
        dbus_client=_make_security_dbus("inactive"),
        selinux_fs_root=tmp_path / "missing_selinuxfs",
        selinux_config_path=cfg,
        lockdown_path=lockdown,
        proc_sys_kernel_root=tmp_path / "missing_sys",
        mounts_path=tmp_path / "missing_mounts",
        proc_net_root=tmp_path / "missing_net",
        proc_root=tmp_path / "missing_proc",
        current_uid=1000,
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"
    assert snap.selinux.enabled is False
    assert snap.selinux.mode == "disabled"
    assert snap.kernel_posture.lockdown_mode == "none"
    assert snap.audit.avc_record_count is None


@pytest.mark.asyncio
async def test_security_collector_unavailable_when_all_sources_missing(tmp_path: Path) -> None:
    async def _down(*_args: Any) -> DbusCallResult:
        return DbusCallResult(ok=False, availability="temporarily_unavailable", error_message="down")

    collector = SecurityCollector(
        dbus_client=ReadOnlyDbusClient(transport_fn=_down),
        selinux_fs_root=tmp_path / "no_selinux",
        selinux_config_path=tmp_path / "no_cfg",
        lockdown_path=tmp_path / "no_lockdown",
        proc_sys_kernel_root=tmp_path / "no_sys",
        mounts_path=tmp_path / "no_mounts",
        proc_net_root=tmp_path / "no_net",
        proc_root=tmp_path / "no_proc",
        current_uid=1000,
    )
    snap, cap = await collector.collect()
    assert snap is None
    assert cap.status == "unavailable"


def test_security_collector_rejects_invalid_journal_scope() -> None:
    with pytest.raises(ValueError, match="Unsupported journal_scope"):
        SecurityCollector(journal_scope="system_all")  # type: ignore[arg-type]
