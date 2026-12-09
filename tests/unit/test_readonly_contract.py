"""Automated structural read-only contract audit across all M1-B boundaries."""

from __future__ import annotations

import inspect
import xml.etree.ElementTree as ET
from pathlib import Path

from fedora_intelligence.daemon.ipc.dbus_service import DBUS_READ_ONLY_METHODS
from fedora_intelligence.daemon.ipc.uds_server import ALLOWED_READ_ONLY_ROUTES
from fedora_intelligence.daemon.service import FedoraIntelligenceService

REPO_ROOT = Path(__file__).resolve().parents[2]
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
