"""Automated structural read-only contract audit across all M1-B through M1-C3 boundaries."""

from __future__ import annotations

import ast
import inspect
import xml.etree.ElementTree as ET
from pathlib import Path

from fedora_intelligence.common.config import DaemonConfig
from fedora_intelligence.daemon.collectors.dbus_client import READ_ONLY_DBUS_ALLOWLIST
from fedora_intelligence.daemon.collectors.security_collector import SecurityCollector
from fedora_intelligence.daemon.ipc.dbus_service import DBUS_READ_ONLY_METHODS
from fedora_intelligence.daemon.ipc.uds_server import ALLOWED_READ_ONLY_ROUTES
from fedora_intelligence.daemon.service import FedoraIntelligenceService

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "fedora_intelligence"
DBUS_XML_PATH = REPO_ROOT / "data" / "dbus" / "io.fedoraintelligence.Daemon1.xml"

FORBIDDEN_VERB_PREFIXES = (
    "set_",
    "delete_",
    "remove_",
    "exec",
    "run_command",
    "shell",
    "restart_",
    "stop_unit",
    "start_unit",
    "install_",
    "upgrade_",
    "modify_",
    "write_config",
    "apply_",
    "remediate",
)

PROHIBITED_MUTATING_DBUS_MEMBERS = frozenset(
    {
        "SetProfile",
        "HoldProfile",
        "ReleaseProfile",
        "SmartUpdate",
        "SmartSelftestStart",
        "SmartSelftestAbort",
        "StartUnit",
        "StopUnit",
        "RestartUnit",
        "ReloadUnit",
        "KillUnit",
        "EnableUnitFiles",
        "DisableUnitFiles",
        "MaskUnitFiles",
        "UnmaskUnitFiles",
        "SetUnitProperties",
        "CreateSingleSnapshot",
        "CreatePreSnapshot",
        "CreatePostSnapshot",
        "DeleteSnapshots",
        "AddAndActivateConnection",
        "ActivateConnection",
        "DeactivateConnection",
        "GetSecrets",
        "GetSettings",
        "RefreshMetadata",
        "addPort",
        "removePort",
        "addService",
        "removeService",
        "setDefaultZone",
    }
)

PROHIBITED_EXEC_MODULES = frozenset({"subprocess", "pty", "shlex"})
PROHIBITED_OS_CALLS = frozenset({"system", "popen", "execv", "execve", "execl", "spawnv", "spawnvp"})
PROHIBITED_PRIVILEGED_STRINGS = frozenset(
    {
        "sudo",
        "pkexec",
        "smartctl",
        "ausearch",
        "/dev/nvme",
        "/var/log/audit",
        ".hermes/config.yaml",
    }
)


def _iter_src_py_files() -> list[Path]:
    return sorted(SRC_ROOT.rglob("*.py"))


def test_uds_routes_are_strictly_get_only() -> None:
    assert ALLOWED_READ_ONLY_ROUTES
    for method, path in ALLOWED_READ_ONLY_ROUTES:
        assert method == "GET", f"Non-GET UDS route forbidden in M1-B: {method} {path}"
        assert path.startswith("/v1/"), f"Unversioned UDS route: {path}"


def test_dbus_xml_matches_readonly_contract() -> None:
    root = ET.fromstring(DBUS_XML_PATH.read_text(encoding="utf-8"))
    iface = root.find("interface")
    assert iface is not None
    assert iface.attrib["name"] == "io.fedoraintelligence.Daemon1"

    methods = {elem.attrib["name"] for elem in iface.findall("method")}
    assert methods == DBUS_READ_ONLY_METHODS
    for name in methods:
        assert name.startswith("Get"), f"Non-read-only D-Bus method name: {name}"

    for prop in iface.findall("property"):
        assert prop.attrib["access"] == "read", f"Writable D-Bus property forbidden: {prop.attrib['name']}"


def test_canonical_service_exposes_no_os_mutation_methods() -> None:
    public_methods = [
        name
        for name, _ in inspect.getmembers(FedoraIntelligenceService, predicate=inspect.isfunction)
        if not name.startswith("_")
    ]
    for name in public_methods:
        if name == "set_dbus_registered":
            continue
        for prefix in FORBIDDEN_VERB_PREFIXES:
            assert not name.startswith(prefix), f"Forbidden mutation-like service method: {name}"


def test_dbus_allowlist_contains_only_readonly_members() -> None:
    assert READ_ONLY_DBUS_ALLOWLIST
    allowed_prefixes = ("Get", "get", "List", "Enumerate", "SmartGet")
    for rule in READ_ONLY_DBUS_ALLOWLIST:
        assert rule.member.startswith(allowed_prefixes), (
            f"Non-read-only D-Bus allowlist member: {rule.interface}.{rule.member}"
        )
        assert rule.member not in PROHIBITED_MUTATING_DBUS_MEMBERS


def test_source_tree_has_no_shell_or_privileged_command_execution() -> None:
    for py_path in _iter_src_py_files():
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in PROHIBITED_EXEC_MODULES, (
                        f"Prohibited execution import {alias.name!r} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in PROHIBITED_EXEC_MODULES, (
                    f"Prohibited execution import from {node.module!r} in {py_path}"
                )
            elif isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "os"
                    and node.func.attr in PROHIBITED_OS_CALLS
                ):
                    raise AssertionError(f"Prohibited os.{node.func.attr}() call in {py_path}")
                if isinstance(node.func, ast.Attribute) and node.func.attr in {
                    "create_subprocess_exec",
                    "create_subprocess_shell",
                }:
                    raise AssertionError(f"Prohibited asyncio subprocess call in {py_path}")
                # Check literal string arguments to function calls (ignore docstrings/comments)
                for arg in list(node.args) + [kw.value for kw in node.keywords]:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        val = arg.value
                        assert val not in PROHIBITED_MUTATING_DBUS_MEMBERS, (
                            f"Prohibited mutating D-Bus member {val!r} passed to call in {py_path}"
                        )
                        for bad in PROHIBITED_PRIVILEGED_STRINGS:
                            assert bad not in val, (
                                f"Prohibited privileged/raw-device string {bad!r} in call arg in {py_path}"
                            )


def test_m1c_collectors_use_allowlisted_dbus_client_not_raw_messagebus() -> None:
    m1c_collectors = [
        SRC_ROOT / "daemon" / "collectors" / "hardware_collector.py",
        SRC_ROOT / "daemon" / "collectors" / "power_collector.py",
        SRC_ROOT / "daemon" / "collectors" / "storage_collector.py",
        SRC_ROOT / "daemon" / "collectors" / "network_collector.py",
        SRC_ROOT / "daemon" / "collectors" / "security_collector.py",
        SRC_ROOT / "daemon" / "collectors" / "services_collector.py",
        SRC_ROOT / "daemon" / "collectors" / "socket_inventory.py",
    ]
    for path in m1c_collectors:
        src = path.read_text(encoding="utf-8")
        assert "dbus_next" not in src, f"{path.name} must use ReadOnlyDbusClient, not dbus_next directly"
        assert "MessageBus" not in src, f"{path.name} must use ReadOnlyDbusClient, not MessageBus directly"


def test_journal_scope_default_remains_user_only() -> None:
    cfg = DaemonConfig()
    assert cfg.journal_scope == "user_only"
    assert cfg.enable_psi_thresholds is False
    assert cfg.enable_domain_collectors is False
    assert SecurityCollector().journal_scope == "user_only"


def test_hermes_plugin_api_source_has_only_get_and_websocket_routes() -> None:
    plugin_api = REPO_ROOT / "hermes-plugin" / "dashboard" / "plugin_api.py"
    tree = ast.parse(plugin_api.read_text(encoding="utf-8"), filename=str(plugin_api))
    mutating_decorators = {"post", "put", "patch", "delete", "options"}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "router"
            and node.func.attr in mutating_decorators
        ):
            raise AssertionError(f"Mutating FastAPI route decorator router.{node.func.attr} forbidden")
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in PROHIBITED_EXEC_MODULES
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in PROHIBITED_EXEC_MODULES
