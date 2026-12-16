# Fedora Intelligence

> [!WARNING]
> **Deprecated — renamed and rewritten as [System Details](https://github.com/x0mh0x/system-details)** (`hermes plugins install system-details`). Fedora Intelligence is no longer maintained and this repository is archived; the pinned catalog commit remains available for existing installs.

> Read-only Fedora system intelligence and diagnostics. Monitor hardware, power, storage, network, security, and system services; investigate system health, incidents, observations, and collector status through natural-language conversations. Provides evidence-based insights without modifying your system.

Fedora Intelligence is a native **Hermes Agent Desktop** plugin backed by an independent, unprivileged Fedora-native daemon (`fi-daemon`). It combines deterministic system health and incident analysis with an embedded GNOME-inspired dashboard, seven native Hermes conversational tools, and a standalone seven-tool MCP stdio server (`fi-mcp`).

## Core Product Principles

- **Hermes Agent Desktop is the sole supported GUI.** No standalone GTK application, no separate web dashboard, and no Hermes core fork.
- **Strictly read-only and unprivileged (Milestone 1).** Zero OS mutation endpoints, zero arbitrary shell execution, and zero root execution (`fi-daemon` refuses `geteuid() == 0`).
- **One canonical backend (`fi-daemon`).** Deterministic health evaluation, incident correlation, SQLite WAL persistence, and policy enforcement live in `fi-daemon`; Hermes UI proxies, native conversational tools, and `fi-mcp` are thin read-only adapters.
- **Epistemic honesty.** Capability availability and observation freshness are tracked independently; missing, stale, or `permission_limited` telemetry is never coerced to zero or `healthy`.

## Intelligence Domains

1. **Hardware** — CPU topology/frequency scaling, thermal sensors, fan RPM (`0 RPM` auto thermal control treated as normal), integrated/discrete GPU detection.
2. **Power** — Battery health/wear, charge thresholds (`pending-charge` pause distinguished from faults), cycle count, read-only UPower profile.
3. **Storage** — NVMe/block health, mount usage, historical media-error awareness, explicit `permission_limited` reporting for Snapper snapshots and Btrfs chunk details.
4. **Network** — Interfaces, counters, NetworkManager connections, `systemd-resolved` DNS, FirewallD zones, and listening-socket exposure classification.
5. **Security** — SELinux mode/policy, kernel security sysctls, listener exposure summary, and explicit `permission_limited` reporting for audit/AVC visibility under `FI_JOURNAL_SCOPE=user_only`.
6. **Services** — System and user `systemd` manager status, failed units, and Hermes Gateway health.

## Interfaces

- **Hermes Agent Desktop UI (`hermes-plugin/desktop/plugin.js`):** Embedded five-tab intelligence center (**Overview**, **Domains**, **Incidents**, **Observations**, **Collectors**) built from TypeScript/TSX (`hermes-plugin/desktop-src/`) against `@hermes/plugin-sdk`, `react`, and `react/jsx-runtime`.
- **Native Hermes Conversational Tools (`hermes-plugin/__init__.py`):** Registers seven read-only tools in `toolset="fedora_intelligence"` (`override=False`):
  - `fi_get_system_overview`, `fi_get_domain_health`, `fi_get_active_incidents`, `fi_get_incident_detail`, `fi_get_observations`, `fi_get_collector_status`, and `fi_investigate`.
- **Standalone MCP Server (`fi-mcp`):** Exposes the same seven read-only tools over newline-delimited JSON-RPC 2.0 stdio (`2024-11-05`) with `readOnlyHint: true` and `destructiveHint: false`. Available for standalone stdio use and not registered in any external MCP client configuration.

## Development Setup

Prerequisites on Fedora Workstation:
- Python 3.13+ with native Fedora RPM bindings (`python3-dbus-next`, `python3-systemd`, `python3-httpx`).
- Node.js 22+ and npm 10+ (for `hermes-plugin/desktop-src/`).
- Hermes Agent 1.0+ (for plugin validation and live desktop mounting).

```bash
# 1. Create an isolated project virtual environment inheriting system RPM bindings read-only
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --no-build-isolation --no-deps -e .

# 2. Optional: install frontend dev dependencies and build an isolated bundle
npm --prefix hermes-plugin/desktop-src ci
npm --prefix hermes-plugin/desktop-src run typecheck
npm --prefix hermes-plugin/desktop-src run build:temp
```

> Packaging note: Milestone 1 uses editable virtual-environment console scripts (`fi-daemon`, `fi-mcp`). Native Fedora RPM packaging and system-wide installation are not yet implemented.

## Running the Standalone MCP Server

With `fi-daemon` running as a `systemd --user` service:

```bash
.venv/bin/fi-mcp
```

`fi-mcp` reads newline-delimited JSON-RPC 2.0 requests from `stdin`, writes protocol responses exclusively to `stdout`, logs diagnostics only to `stderr`, and exits cleanly on EOF.

## Running Tests & Validation

```bash
# Python lint, strict typecheck, and regression suite
.venv/bin/ruff check src hermes-plugin/__init__.py tests/unit/test_m1e1_conversational_tools.py tests/unit/test_m1e3_investigation.py tests/unit/test_m1e5_mcp_investigation.py
.venv/bin/mypy src
.venv/bin/pytest --ignore=tests/unit/test_m1a_plugin_contract.py --ignore=tests/unit/test_m1c3_hermes_proxy.py

# Frontend tests
npm --prefix hermes-plugin/desktop-src test

# Hermes plugin validation and runtime doctor
hermes plugins validate hermes-plugin
hermes plugins doctor fedora-intelligence
```

## Documentation

- [Project Closeout & Final Architecture](docs/PROJECT-CLOSEOUT.md)
- [M1-B Security Audit Addendum (Journal Access & `wheel` Boundary)](docs/architecture/m1b_security_audit_addendum.md)
- [M1-A Hermes Operational Setup Log](docs/operations/m1a_hermes_setup_log.md)
- [M1-B Daemon Operational Setup & Rollback Log](docs/operations/m1b_setup_log.md)
