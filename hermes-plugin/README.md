# Fedora Intelligence (Hermes Agent Plugin)

> Read-only Fedora system intelligence and diagnostics. Monitor hardware, power, storage, network, security, and system services; investigate system health, incidents, observations, and collector status through natural-language conversations. Provides evidence-based insights without modifying your system.

## Overview

Fedora Intelligence integrates Fedora Workstation observability natively into **Hermes Agent Desktop** and **Hermes Agent**. It provides:

- **Six system intelligence domains:**
  1. **Hardware** — CPU topology and frequency scaling, thermal zones, fan RPM (`0 RPM` automatic thermal control recognized as normal), and GPU detection.
  2. **Power** — Battery wear/capacity vs. design energy, cycle count, charging thresholds (`pending-charge` recognized as threshold control), and read-only power profiles.
  3. **Storage** — NVMe/block health, mount usage, historical media-error notes, and explicit `permission_limited` reporting for Snapper snapshots and Btrfs chunk details.
  4. **Network** — Interfaces, counters, NetworkManager connections, `systemd-resolved` DNS, FirewallD zones, and listening-socket exposure classification.
  5. **Security** — SELinux mode/policy, kernel security sysctls, listener exposure summary, and explicit `permission_limited` reporting for audit/AVC visibility.
  6. **Services** — Read-only `systemd` system and user manager status, failed units, and Hermes Gateway service health.
- **Embedded Hermes Desktop Dashboard:** Five native tabs (**Overview**, **Domains**, **Incidents**, **Observations**, **Collectors**) built strictly on `@hermes/plugin-sdk`, `react`, and `react/jsx-runtime`.
- **Seven read-only conversational tools** (`toolset="fedora_intelligence"`, `override=False`):
  - `fi_get_system_overview`
  - `fi_get_domain_health`
  - `fi_get_active_incidents`
  - `fi_get_incident_detail`
  - `fi_get_observations`
  - `fi_get_collector_status`
  - `fi_investigate` (`target`: `"system"`, `"domain"`, or `"incident"`)

## Requirements

- **Operating System:** Fedora Workstation (tested on Fedora Workstation 45 / GNOME).
- **Hermes Agent:** `>=1.0.0`.
- **Separate Backend Service:** `fi-daemon` running as an unprivileged `systemd --user` service. Without `fi-daemon`, the plugin installs cleanly and reports structured `daemon_offline` errors and an offline UI banner.
- **Backend Python & Fedora System Packages:** Python 3.13+ with Fedora RPM bindings `python3-dbus-next`, `python3-systemd`, and `python3-httpx` (plus `pydantic>=2.10,<3.0` inside an isolated project virtual environment).

## Installation

Installation consists of two independent phases: installing the Hermes plugin and installing the local `fi-daemon` user service.

### Phase 1 — Install the Hermes Plugin

```bash
hermes plugins install fedora-intelligence
hermes plugins enable fedora-intelligence
```

Start a new Hermes chat session (or reopen Hermes Desktop) to load the seven `fi_*` tools and the **Fedora Intelligence** sidebar view.

### Phase 2 — Install and Activate `fi-daemon`

1. **Ensure Fedora system Python bindings are installed** (standard Fedora RPMs, never `sudo pip`):

   ```bash
   sudo dnf install python3-dbus-next python3-systemd python3-httpx
   ```

2. **Clone the repository and install `fi-daemon` into an isolated virtual environment:**

   ```bash
   git clone https://github.com/x0mh0x/fedora-intelligence.git
   cd fedora-intelligence
   python3 -m venv --system-site-packages .venv
   .venv/bin/pip install -e .
   ```

3. **Render and install the unprivileged `systemd --user` unit from `data/systemd/fi-daemon.service.in`:**

   ```bash
   mkdir -p ~/.config/systemd/user
   sed \
     -e "s|@EXEC_START@|${PWD}/.venv/bin/fi-daemon|g" \
     -e "s|^TimeoutStartSec=15$|TimeoutStartSec=45|" \
     data/systemd/fi-daemon.service.in \
     > ~/.config/systemd/user/fi-daemon.service
   sed -i '/^Environment=FI_JOURNAL_PROBE_INTERVAL_SECONDS=300$/a Environment=FI_ENABLE_DOMAIN_COLLECTORS=true' \
     ~/.config/systemd/user/fi-daemon.service
   ```

4. **Enable and start `fi-daemon.service`:**

   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now fi-daemon.service
   ```

5. **Verify the service and AF_UNIX socket:**

   ```bash
   systemctl --user status fi-daemon.service --no-pager
   ls -la "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/fedora-intelligence/daemon.sock"
   ```

   Expected: `active (running)` and a mode-`0600` socket owned by your user account.

## Security and Privacy Disclosure

- **Strictly read-only:** Both the Hermes plugin and `fi-daemon` expose zero mutation, remediation, or host-configuration endpoints. No shell commands are executed by the plugin or conversational tools.
- **Separate local unprivileged daemon:** `fi-daemon` runs under your normal user account (`systemd --user`), refuses to start as `root`, and listens only on a private local mode-`0600` AF_UNIX socket (`$XDG_RUNTIME_DIR/fedora-intelligence/daemon.sock`).
- **No external network calls or credentials:** Neither the plugin nor `fi-daemon` contacts third-party APIs, sends analytics, or collects/stores user credentials or OAuth tokens.
- **Local telemetry & persistence:** `fi-daemon` reads local host telemetry (sysfs, `/proc`, UPower, UDisks2, NetworkManager, FirewallD, SELinux, read-only `systemd` D-Bus) and stores observation/incident history locally in `~/.local/share/fedora-intelligence/state.db` (`0600`).
- **Default permission boundaries:**
  - `FI_JOURNAL_SCOPE=user_only` disables system journal reads by default (`data_threshold=256`, cached every `300s`).
  - SELinux AVC counts (`CAP_AUDIT_READ`), Snapper snapshots, Btrfs chunk allocation (`CAP_SYS_ADMIN`), and other-UID process attribution remain explicitly `permission_limited`.
  - Missing, null, stale, or permission-limited telemetry is never reported as zero or healthy.

## Troubleshooting

- **Tools return `daemon_offline` or Desktop shows an offline state:** Confirm `fi-daemon.service` is running (`systemctl --user status fi-daemon.service --no-pager`) and that `$XDG_RUNTIME_DIR/fedora-intelligence/daemon.sock` exists with `0600` permissions.
- **Socket unavailable at a custom path:** Set `FI_SOCKET_PATH` only if you intentionally relocated the daemon socket.
- **Observations marked `permission_limited` with `null` values:** Expected under unprivileged operation (`FI_JOURNAL_SCOPE=user_only`, no `CAP_AUDIT_READ`/`CAP_SYS_ADMIN`). `null` means unknown/unobservable, never zero.
- **Daemon startup timeout or failure:** Inspect user logs via `journalctl --user -u fi-daemon.service -n 50 --no-pager` and verify Fedora RPM bindings (`python3-dbus-next`, `python3-systemd`, `python3-httpx`) are importable in `.venv/bin/python3`.
- **Plugin validation or discovery issues:** Run `hermes plugins doctor fedora-intelligence` and confirm `registrations: 7 tool(s), 0 hook(s)` and `Status: enabled`.

## Uninstallation

1. **Remove the Hermes plugin:**

   ```bash
   hermes plugins disable fedora-intelligence
   hermes plugins remove fedora-intelligence
   ```

2. **Stop and remove `fi-daemon.service`:**

   ```bash
   systemctl --user disable --now fi-daemon.service
   rm -f ~/.config/systemd/user/fi-daemon.service
   systemctl --user daemon-reload
   ```

3. **Optional — delete local observation history and backups:** Only remove local SQLite observation history (`state.db`, `state.db-wal`, `state.db-shm`) and rollback backups inside `~/.local/share/fedora-intelligence/` (for example via your file manager or `rm -i` on the specific files) if you no longer need stored diagnostic history.

## Documentation

- **Repository:** https://github.com/x0mh0x/fedora-intelligence
- **Architecture & Project Closeout:** https://github.com/x0mh0x/fedora-intelligence/blob/main/docs/PROJECT-CLOSEOUT.md
- **Security Audit Addendum:** https://github.com/x0mh0x/fedora-intelligence/blob/main/docs/architecture/m1b_security_audit_addendum.md

*(Maintainer note: `hermes-plugin/_bundled_src/` is generated from canonical `src/fedora_intelligence/` via `python3 scripts/sync_plugin_bundle.py` and verified byte-for-byte in CI via `python3 scripts/sync_plugin_bundle.py --check`.)*
