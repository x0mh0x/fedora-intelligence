# Fedora Intelligence — Project Closeout (Milestone 1)

**Status:** Complete (M1-A through M1-E5.2)  
**License:** GPL-3.0-or-later  
**Target Environment Verified:** Lenovo ThinkPad X1 Carbon Gen 5 (Intel Core i7-7600U, 16 GB RAM) · Fedora Workstation 45 · GNOME · Hermes Agent 1.0  
**Operational Posture:** Unprivileged, strictly read-only, capability-aware, freshness-aware, explainable

---

## 1. Project Purpose

> **Plugin Description:** Read-only Fedora system intelligence and diagnostics. Monitor hardware, power, storage, network, security, and system services; investigate system health, incidents, observations, and collector status through natural-language conversations. Provides evidence-based insights without modifying your system.

Fedora Intelligence provides an AI-assisted system health, observability, and diagnostic companion integrated natively into **Hermes Agent Desktop** on Fedora Workstation. It pairs a Fedora-native unprivileged Python daemon (`fi-daemon`) with a deterministic health/incident engine, persistent SQLite observation history, an embedded GNOME-inspired Hermes Desktop UI, seven native Hermes conversational tools, and an independently executable seven-tool MCP stdio server (`fi-mcp`).

---

## 2. Final Architecture

Key frozen architectural boundaries:

- **Hermes Agent Desktop is the sole supported GUI** — no standalone GTK application, no separate web dashboard, and no fork or modification of Hermes core.
- **Native Hermes plugin is the primary conversational integration** — registers exactly seven read-only tools in `toolset="fedora_intelligence"` with `override=False`.
- **Standalone seven-tool MCP server (`fi-mcp`)** — independently usable via newline-delimited JSON-RPC 2.0 stdio (`2024-11-05`), sharing the exact same canonical service layer; **not** registered in any external MCP client configuration.
- **Unprivileged, strictly read-only backend (`fi-daemon`)** — runs as a `systemd --user` service (refuses to run as `root`); M1-C4 backend and M1-D5.1 desktop visual design are frozen.

```text
Hermes Agent Desktop (Sole GUI)              External Stdio MCP Client (Optional)
 ├─ Embedded Plugin UI (desktop/plugin.js)    └─ fi-mcp (src/fedora_intelligence/mcp/)
 │    └─ Authenticated GET/WS Proxy                └─ 7 tools over JSON-RPC 2.0 stdio
 │         (dashboard/plugin_api.py)                       │
 └─ Native Hermes Agent Tools (__init__.py)                │
      └─ 7 tools (M1-E1 + M1-E3)                           │
           └──────────────┬────────────────────────────────┘
                          ▼
         Canonical Conversational & Investigation Services
         (ConversationalToolService + InvestigationService)
                          │
              ReadOnlyDaemonClient (AF_UNIX HTTP/1.1 GET-only)
                          ▼
  ┌──────────────────────────────────────────────────────────┐
  │ fi-daemon (systemd --user, unprivileged, mode 0600 UDS)  │
  │  ├─ Dual IPC: AF_UNIX /v1/* (primary) + Session D-Bus    │
  │  ├─ 6 Domain Collectors + 3 Core Probes (Tiered Sched.)  │
  │  ├─ Deterministic HealthEngine & IncidentEngine          │
  │  └─ SQLite WAL Persistence (schema v2, mode 0600)        │
  └──────────────────────────────────────────────────────────┘
```

---

## 3. Six System Intelligence Domains & Collectors

All collectors run on a tiered `CollectorScheduler` (`src/fedora_intelligence/daemon/collectors/scheduler.py`) and access system/session D-Bus exclusively through an allowlisted read-only helper (`src/fedora_intelligence/daemon/collectors/dbus_client.py`).

| Domain | Collector Module | Primary Sources | Key Domain Signals |
|---|---|---|---|
| **Hardware** | `collectors/hardware.py` | `/sys/devices/system/cpu`, `hwmon`, thermal zones, ThinkPad ACPI, DMI, DRM | CPU model/topology/scaling, package temps (sentinel values rejected), fan RPM (`0 RPM` auto-control treated as normal, not fault), integrated GPU, `discrete_gpu` (`not_detected` non-fault) |
| **Power** | `collectors/power.py` | UPower D-Bus, `/sys/class/power_supply`, `UPower.PowerProfiles` | Charge state, battery wear vs design capacity, cycle count, ThinkPad charge thresholds (`pending-charge` pause treated as normal), read-only power profile |
| **Storage** | `collectors/storage.py` | UDisks2 D-Bus, `/sys/block`, `/proc/mounts`, NVMe/SMART metadata | Block devices, NVMe temperature & wear, mount usage, historical media-error notes, explicit `permission_limited` for Btrfs chunk ioctls and Snapper snapshots |
| **Network** | `collectors/network.py` | NetworkManager D-Bus, `systemd-resolved`, FirewallD D-Bus, `/proc/net`, `/sys/class/net` | Interfaces, carrier/RX/TX counters, active connections, DNS state, FirewallD zones, listening socket exposure (known expected endpoints such as Hermes TCP `9120` distinguished from unidentified wildcard listeners; external reachability never assumed) |
| **Security** | `collectors/security.py` | `/sys/fs/selinux`, `/proc/sys/kernel`, FirewallD/socket summary, `auditd` | SELinux enforcing/policy state, kernel security sysctls, listener exposure summary, explicit `permission_limited` for `audit_avc_visibility` (`avc_record_count=null`, never `0`) |
| **Services** | `collectors/services.py` | `org.freedesktop.systemd1` (system + user read-only) | System and user manager health, failed units, Hermes Gateway unit status, explicit `permission_limited` for other-UID process attribution |

Core M1-B probes (`host_metrics`, `systemd_probe`, `journal_probe`) run alongside the six domain collectors (9 collectors total).

---

## 4. Health Engine, Incident Engine & Observation Persistence

- **Health Engine (`daemon/intelligence/health_engine.py`):** Deterministic, rule-based evaluation producing per-domain and overall system severities (`healthy`, `info`, `attention`, `warning`, `critical`, `unknown`) with categorical backend confidence (`high`, `medium`, `low` — never fabricated numerical scores) and explicit `data_quality_notes`. PSI pressure thresholds remain disabled until calibrated.
- **Incident Engine (`daemon/intelligence/incident_engine.py`):** Correlates recurring incident-candidate findings into persistent lifecycle records (`active`, `resolved`) with deterministic fingerprints, correlation keys, occurrence counts, healthy streaks, provenance, and backend-linked `observation_ids`. Lifecycle state is strictly daemon-managed (zero client resolve/acknowledge endpoints).
- **Observation Persistence (`daemon/storage/sqlite_store.py`):** SQLite in WAL mode at `~/.local/share/fedora-intelligence/state.db` (`0600`), versioned schema migrations (`v1` → `v2`), storing normalized observations, domain/system health snapshots, and incident lifecycle history.
- **Independent Availability vs. Freshness:** Every feature reports capability availability (`available`, `unsupported`, `not_detected`, `permission_limited`, `dependency_missing`, `temporarily_unavailable`, `disabled_by_policy`, `unknown`) strictly independently from observation freshness (`fresh`, `aging`, `stale`, `unavailable`, `unknown`).

---

## 5. Read-Only Daemon & Dual IPC Architecture

- **Primary IPC — AF_UNIX HTTP/1.1 (`daemon/ipc/uds_server.py`):** Listens on `$XDG_RUNTIME_DIR/fedora-intelligence/daemon.sock` (directory `0700`, socket `0600`) with `SO_PEERCRED` verification, strict GET-only routing, bounded timeouts, and versioned `/v1/*` JSON schemas (`/v1/status`, `/v1/overview`, `/v1/capabilities`, `/v1/capabilities/freshness`, `/v1/health/system`, `/v1/health/domains/{domain}`, `/v1/observations`, `/v1/observations/{id}`, `/v1/incidents`, `/v1/incidents/history`, `/v1/incidents/{id}`, `/v1/probes/journal`).
- **Native Linux IPC — Session D-Bus (`daemon/ipc/dbus_service.py`):** Exposes `io.fedoraintelligence.Daemon1` over the user session bus backed by the exact same canonical service layer and Pydantic contracts.
- **Hermes Proxy (`hermes-plugin/dashboard/plugin_api.py`):** Thin authenticated GET-only FastAPI router plus a read-only `/events` WebSocket heartbeat mounted by Hermes Gateway under `/api/plugins/fedora-intelligence/*`.

---

## 6. Hermes Agent Desktop Integration

- **Manifest & Entry Point:** `hermes-plugin/plugin.yaml` (Manifest v2, declaring all 7 tools) and `hermes-plugin/__init__.py` (deterministic repository-relative import resolution with `hermes plugins doctor` staged-copy fallback; compatible with Hermes's isolated Python 3.14 `-I` runtime).
- **Frontend Source & Build (`hermes-plugin/desktop-src/`):** Modular TypeScript/TSX compiled via deterministic `esbuild` into a single ESM artifact `hermes-plugin/desktop/plugin.js` (`274,071` bytes). Strictly restricted to three approved external imports: `@hermes/plugin-sdk`, `react`, and `react/jsx-runtime`.
- **UI Experience:** Single Hermes sidebar entry (`Fedora Intelligence`) with five tabs — **Overview**, **Domains** (all 6 domains), **Incidents**, **Observations**, and **Collectors** — styled with a scoped GNOME Adwaita × Linear × ChatGPT token system (`.fi-root`), full light/dark theme support, harmonized Adwaita-inspired button hierarchy (`ActionButton`), and zero mutation or remediation controls.

---

## 7. Seven Native Conversational Tools & `fi_investigate`

Implemented 100% in Python stdlib under `src/fedora_intelligence/conversational/` (M1-E1) and `src/fedora_intelligence/conversational/m1e3/` (M1-E3), registered with `toolset="fedora_intelligence"` and `override=False`:

1. `fi_get_system_overview` — overall severity, six domain summaries, host snapshot, collector/freshness summary, journal policy.
2. `fi_get_domain_health` — detailed deterministic assessment, findings, capability, freshness, and bounded observations for one domain.
3. `fi_get_active_incidents` — bounded active incidents with optional domain/severity filters.
4. `fi_get_incident_detail` — single incident lifecycle, recurrence, correlation key, provenance, and linked observation IDs.
5. `fi_get_observations` — bounded normalized observations with domain/feature/type/availability filters (never coerces `null` to `0`).
6. `fi_get_collector_status` — per-collector availability, freshness, consecutive failures, missing permissions, and journal policy.
7. `fi_investigate` — higher-level contextual investigation workflow assembling grounded evidence packages (`investigation`, `summary`, `findings`, `incidents`, `observations`, `collectors`, `limitations`, `suggested_follow_up`) for `target="system"`, `target="domain"`, or `target="incident"`. Strictly separates backend-linked observations (`linked_observation`) from contextual domain evidence (`contextual_domain_evidence_not_confirmed_cause`), tolerates partial endpoint failures (`status="partial"`), and never fabricates causation or remediation commands.

---

## 8. Seven-Tool Standalone MCP Server (`fi-mcp`)

- **Canonical Implementation (`src/fedora_intelligence/mcp/server.py`, `cli.py`):** Exposes the exact same 7 read-only tools over newline-delimited JSON-RPC 2.0 stdio (`protocolVersion: "2024-11-05"`), sharing one `ReadOnlyDaemonClient`, one `ConversationalToolService`, and one `InvestigationService`.
- **MCP Tool Annotations (all 7 tools):** `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`, and `additionalProperties: false`.
- **Executable Entry Point:** Declared in `pyproject.toml` as `fi-mcp = "fedora_intelligence.mcp.cli:main"`. Stdout carries strictly JSON-RPC 2.0 protocol frames; diagnostics go exclusively to stderr; exits cleanly (`0`) on EOF.
- **External Client Status:** Standalone only — **not** registered in Hermes `~/.hermes/config.yaml`, Claude Desktop, or any other external MCP client configuration.

### Running `fi-mcp` Locally (Development Environment)

```bash
# Install editable console scripts inside the project virtual environment
.venv/bin/pip install --no-build-isolation --no-deps -e .

# Start fi-mcp over stdio (reads JSON-RPC 2.0 requests on stdin, writes responses on stdout)
.venv/bin/fi-mcp

# Optional bounded flags
.venv/bin/fi-mcp --socket-path /run/user/$(id -u)/fedora-intelligence/daemon.sock --timeout 2.0
```

---

## 9. Security Model & Permission Boundaries

- **Unprivileged Execution:** `fi-daemon` runs under the normal user account (`systemd --user`), refuses `geteuid() == 0`, runs with `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `UMask=0077`, `RestrictAddressFamilies=AF_UNIX`, and private mode-`0600` socket/database files.
- **Structural Read-Only Enforcement:** Zero `POST`/`PUT`/`PATCH`/`DELETE` HTTP endpoints; allowlisted read-only GET routes in `ReadOnlyDaemonClient`; allowlisted read-only D-Bus calls in `ReadOnlyDbusClient`; static AST audits verify zero `subprocess`, `sqlite3`, `dbus_next`, `systemd`, `eval`/`exec`, or write HTTP verbs across conversational and MCP modules.
- **Journal Policy (`FI_JOURNAL_SCOPE=user_only`):** Default policy disables `SYSTEM_ONLY` journal probing, caps libsystemd payloads (`data_threshold = 256` bytes), caches probes (`FI_JOURNAL_PROBE_INTERVAL_SECONDS=300`), and never recommends adding users to `wheel` (see [m1b_security_audit_addendum.md](architecture/m1b_security_audit_addendum.md)).
- **Redaction & Epistemic Integrity:** Recursive redaction masks sensitive keys (`password`, `secret`, `token`, `psk`, `api_key`, `credential`, `private_key`, `authorization`, `cookie`, `passphrase`), strips tracebacks, and scrubs local filesystem paths. `null`/missing/`permission_limited` values are never coerced to `0` or `healthy`.
- **Explicit Visibility Limitations:** Under unprivileged execution with `FI_JOURNAL_SCOPE=user_only`, system journal logs, SELinux audit/AVC counts (`CAP_AUDIT_READ`), Snapper snapshots, Btrfs chunk details (`CAP_SYS_ADMIN`), and other-UID process attribution remain explicitly `permission_limited`.

---

## 10. Systemd User Service & Environment Configuration

- **Unit Template:** `data/systemd/fi-daemon.service.in` → installed to `~/.config/systemd/user/fi-daemon.service`.
- **Key Environment Variables:**
  - `FI_ENABLE_DOMAIN_COLLECTORS=true` — activates the six domain collectors (default `false` in M1-B baseline).
  - `FI_JOURNAL_SCOPE=user_only` — default journal policy (`user_only` | `auto`).
  - `FI_JOURNAL_PROBE_INTERVAL_SECONDS=300` — journal probe cache TTL (`15..3600`).
  - `FI_SOCKET_PATH` — optional AF_UNIX socket path override (defaults to `$XDG_RUNTIME_DIR/fedora-intelligence/daemon.sock`).
  - `FI_DB_PATH` — optional SQLite path override (defaults to `~/.local/share/fedora-intelligence/state.db`).

---

## 11. Development Setup, Build & Test Commands

### Prerequisites
- Fedora Workstation with Python 3.13+ (verified on Python 3.15.2) and native RPM bindings (`python3-dbus-next`, `python3-systemd`, `python3-httpx`).
- Node.js 22+ and npm 10+ for desktop frontend development (`hermes-plugin/desktop-src/`).
- Hermes Agent 1.0+ (isolated Python 3.14 runtime) for plugin validation and desktop mounting.

> **Note:** Native Fedora RPM packaging (`/usr/bin/fi-daemon`, `/usr/bin/fi-mcp`) is **not** part of Milestone 1; current installation uses an isolated project `.venv` with `--system-site-packages` (never `sudo pip` or modifying system Python).

### Setup & Build
```bash
# Python environment (inherits Fedora RPM bindings read-only)
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --no-build-isolation --no-deps -e .

# Desktop plugin TypeScript check & isolated production build (outputs desktop-src/dist/plugin.js)
npm --prefix hermes-plugin/desktop-src ci
npm --prefix hermes-plugin/desktop-src run typecheck
npm --prefix hermes-plugin/desktop-src run build:temp
```

### Validation & Test Suite
```bash
# Python static checks & backend/conversational/MCP tests
.venv/bin/ruff check src hermes-plugin/__init__.py tests/unit/test_m1e1_conversational_tools.py tests/unit/test_m1e3_investigation.py tests/unit/test_m1e5_mcp_investigation.py
.venv/bin/mypy src
.venv/bin/pytest --ignore=tests/unit/test_m1a_plugin_contract.py --ignore=tests/unit/test_m1c3_hermes_proxy.py

# Frontend tests (49 tests)
npm --prefix hermes-plugin/desktop-src test

# Hermes plugin admission & runtime doctor
hermes plugins validate hermes-plugin
hermes plugins doctor fedora-intelligence
```

---

## 12. Deployment, Backup & Rollback Architecture

- **Plugin Link:** `~/.hermes/plugins/fedora-intelligence` symlinks to `<repo>/hermes-plugin`; Hermes Desktop synchronizes `hermes-plugin/desktop/plugin.js` into `~/.hermes/desktop-plugins/fedora-intelligence/plugin.js`.
- **Backup Location:** Mode-`0600` SHA-256-verified backups of SQLite (`v1` pre-migration), desktop bundles, plugin manifest/entrypoint, systemd unit, and `~/.hermes/config.yaml` are preserved outside the repository under `~/.local/share/fedora-intelligence/backups/` and `~/.hermes/backups/`.
- **Targeted Rollback Rule:** Never blindly overwrite `~/.hermes/config.yaml` from an older backup; roll back only the targeted `plugins` entries (e.g., `hermes plugins disable fedora-intelligence`) or restore specific backed-up plugin/unit artifacts atomically. Operational logs are recorded in [m1a_hermes_setup_log.md](operations/m1a_hermes_setup_log.md) and [m1b_setup_log.md](operations/m1b_setup_log.md).

---

## 13. Known Limitations & Technical Debt

1. **Unprivileged telemetry gaps (by design):** System journal, SELinux AVC counts, Snapper snapshots, Btrfs chunk allocation, and other-UID process attribution remain `permission_limited`.
2. **Observation severity contract:** `NormalizedObservation` does not carry a `severity` field in the frozen M1-C4 API; severity lives on `DomainHealthAssessment`, `HealthFinding`, and `IncidentRecord`.
3. **Ephemeral UDP listener rotation:** `network.listener.unidentified_wildcard` correlates by port string, so rotating ephemeral UDP ports from other-UID/unattributed processes can generate separate attention incidents.
4. **Incident linked-observation lookup cap:** `fi_investigate` performs at most 5 direct `/v1/observations/{id}` lookups for linked IDs outside the recent domain slice and discloses remaining unretrieved IDs in `limitations.missing_relationships`.
5. **Development-only packaging:** `fi-daemon` and `fi-mcp` currently install via editable `.venv` console scripts rather than signed Fedora RPMs.
6. **Standalone MCP only:** `fi-mcp` is verified standalone over stdio and not registered in any external MCP client configuration.

---

## 14. Completed Milestone Summary

| Milestone | Scope | Key Outcome |
|---|---|---|
| **M1-A** | Minimal Hermes Desktop plugin proof | Verified Unified Plugin discovery, sidebar, embedded route, authenticated GET/WS API, disable/re-enable |
| **M1-B** | Backend foundation & security hardening | Unprivileged `fi-daemon` (`systemd --user`), mode-`0600` AF_UNIX + Session D-Bus, SQLite WAL v1, `FI_JOURNAL_SCOPE=user_only`, `data_threshold=256`, probe caching |
| **M1-C1 – M1-C4** | Six intelligence domains, health/incident engines, live deployment | Hardware/Power/Storage/Network/Security/Services collectors, HealthEngine, IncidentEngine, SQLite v2 migration, live activation |
| **M1-D1 – M1-D6, D5.1/D5.2** | Native Hermes Desktop UI & visual refinement | TypeScript/esbuild 5-tab dashboard, GNOME Adwaita × Linear × ChatGPT design system, harmonized buttons, deployed & visually accepted |
| **M1-E1 – M1-E2** | Read-only conversational tools & Hermes activation | 6 canonical stdlib tools + live Hermes activation via non-disruptive `reload-plugins` |
| **M1-E3 – M1-E4** | Contextual investigation (`fi_investigate`) & activation | Isolated evidence aggregator across system/domain/incident targets + live Hermes 7-tool activation & natural-language verification |
| **M1-E5.1 – M1-E5.2** | Standalone 7-tool MCP server & `fi-mcp` CLI | Unified canonical 7-tool MCP server, `fi-mcp` console script, real subprocess stdio verification |

---

## 15. Future Development Opportunities (Suggestions Only — Not Commitments)

- **Native Fedora RPM Packaging:** Package `fi-daemon`, `fi-mcp`, systemd unit files, and optional split-privilege `fedora-intelligence` system collector (`SupplementaryGroups=systemd-journal`, no `wheel` membership) for clean Fedora Workstation deployment.
- **Historical Trends & Calibrated PSI Thresholds:** Leverage SQLite v2 observation history for trend visualizations and calibrate CPU/memory/I/O PSI alerting thresholds.
- **Controlled Phase 4 Operations:** Explicit human-approved operational playbooks with strict allowlists, Snapper pre/post snapshot support where authorized, and explicit in-UI confirmation (accounting for Fedora Workstation `wheel` Polkit behavior).
- **Optional External MCP Client Registration:** Connect `fi-mcp` to external MCP clients when desired, while avoiding tool-name duplication with Hermes's native plugin.
