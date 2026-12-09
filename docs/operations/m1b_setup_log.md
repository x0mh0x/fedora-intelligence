# Milestone M1-B — Operational Setup, Integration & Rollback Log

**Date (UTC):** `2026-12-09`  
**Stage:** `M1-B` (Independent `fi-daemon` Backend Foundation, Dual IPC, SQLite WAL, Initial Collectors)  
**Target Host:** Lenovo ThinkPad X1 Carbon Gen 5 · Fedora Workstation 45 · `systemd 262.2` · `Hermes Agent v1.0.0+537.g8adc0f9`

---

## 1. Host & User-Session Changes Recorded

### A. Isolated Project Virtual Environment (No System Python Modification)
- Created `<repo>/.venv` via `python3 -m venv --system-site-packages .venv`.
- Inherited native Fedora 45 RPM bindings read-only: `dbus_next`, `systemd.journal`, `systemd.daemon`, `httpx`, `sqlite3`.
- Installed pure-Python project/dev dependencies strictly inside `<repo>/.venv`: `pydantic==2.14.4`, `pytest==9.2.0`, `pytest-asyncio==1.5.0`, `mypy==2.4.1`, `ruff==0.17.6`, plus editable `fedora-intelligence==0.1.0`.
- **Zero** `sudo pip` calls, **zero** writes to `/usr/lib/python3.15/site-packages`, **zero** writes to Hermes's Python 3.14.9 venv.

### B. Unprivileged `systemd --user` Service
- Installed unit file rendered from `data/systemd/fi-daemon.service.in`:
  - Path: `/home/husain/.config/systemd/user/fi-daemon.service`
  - Enabled symlink: `/home/husain/.config/systemd/user/default.target.wants/fi-daemon.service`
  - Pre-existing user units (`hermes-gateway.service`, `homeserver-cloud.service`) left completely untouched.
- Runtime artifacts created automatically with restrictive permissions:
  - `/run/user/1000/fedora-intelligence/` (`0700`) → `daemon.sock` (`0600`)
  - `/home/husain/.local/share/fedora-intelligence/` (`0700`) → `state.db`, `state.db-wal`, `state.db-shm` (`0600`)

### C. Targeted Hermes Configuration Backup & Live Gateway Reload
- **Pre-change Backup Path:** `/home/husain/.hermes/backups/config.yaml.pre-m1b-enable.20261209T144312Z.bak` (`0600`)
- **SHA-256 (verified identical to source before change):**
  `8e45e2fde9462c76ca8bd5012857497a1dd763cf4d019fe97d30dd29ced61384`
- **Targeted Change:** Enabled `fedora-intelligence` via `hermes plugins enable fedora-intelligence` (which had been toggled to `disabled` during interactive M1-A testing) without modifying any unrelated settings (`disk-cleanup`, `hermes-genui`, `hermes-mobile-app-connector`, `security-guidance` all preserved intact):
  ```diff
    enabled:
      - disk-cleanup
  +   - fedora-intelligence
      - hermes-genui
      - hermes-mobile-app-connector
      - security-guidance
  - disabled:
  -   - fedora-intelligence
  + disabled: []
  ```
- Ran `hermes gateway restart` so Hermes Gateway mounted the updated read-only `plugin_api.py` proxy routes (`/daemon/status`, `/daemon/overview`, `/daemon/capabilities`, `/daemon/probes/journal`) alongside the preserved M1-A `/ping` and `/events` endpoints.

---

## 2. Empirical Resource Measurements (`fi-daemon.service` on ThinkPad X1 Carbon Gen 5)

Measured on live steady-state `fi-daemon.service` (PID `26962`, post-crash recovery, 30-second idle window, 15s sampling cadence, 60s flush cadence):

| Metric | Measured Value | Source |
|---|---|---|
| Steady-state Idle CPU (30s window) | **`0.1790%`** (`53,705 µs` / `30,000,000 µs`) | `/sys/fs/cgroup/.../fi-daemon.service/cpu.stat` |
| Cgroup `MemoryCurrent` | **`25.38 MiB`** (`26,615,808 B`) | `systemctl --user show fi-daemon.service` |
| Cgroup `MemoryPeak` | **`27.09 MiB`** (`28,405,760 B`) | `systemctl --user show fi-daemon.service` |
| Process `PSS` | **`31.34 MiB`** (`32,093 kB`) | `/proc/26962/smaps_rollup` |
| Process `RSS` (incl. shared libs) | **`48.01 MiB`** (`49,160 kB`) | `/proc/26962/smaps_rollup` |
| Process `Private_Dirty` | **`24.76 MiB`** (`25,352 kB`) | `/proc/26962/smaps_rollup` |
| Active Tasks / Threads | **`2`** (limit: `32`) | `systemctl --user show fi-daemon.service` |
| Disk Write I/O (30s idle window) | **`40,960 B`** (~1.36 KB/s WAL flush) | `/proc/26962/io` |

---

## 3. Operational Activation of M1-B Journal Security Policy (`2026-12-09T15:00:01Z`)

- **Backup Created Before Unit Update:**
  - Path: `/home/husain/.local/share/fedora-intelligence/fi-daemon.service.pre-hardening.20261209T150001Z.bak` (`0600`)
  - SHA-256: `fd3df764f8ff75128941cc023efe33e08a355304a25eac68996f0459e0d9ebce`
- **Minimal Targeted Change Applied to `/home/husain/.config/systemd/user/fi-daemon.service`:**
  - Added `Environment=FI_JOURNAL_SCOPE=user_only`
  - Added `Environment=FI_JOURNAL_PROBE_INTERVAL_SECONDS=300`
  - Updated hardening comment to match `data/systemd/fi-daemon.service.in`
  - Preserved all existing `ExecStart`, hardening directives, resource limits, and unrelated settings.
- **Activation Commands:**
  ```bash
  systemctl --user daemon-reload
  systemctl --user restart fi-daemon.service
  ```
- **Live Verification (`PID 27684`):**
  - `/proc/27684/environ` confirmed `FI_JOURNAL_SCOPE=user_only` and `FI_JOURNAL_PROBE_INTERVAL_SECONDS=300`.
  - Live AF_UNIX `/v1/probes/journal`, Session D-Bus `GetJournalProbe`, and Hermes Gateway `/api/plugins/fedora-intelligence/daemon/probes/journal` all confirmed `journal_scope="user_only"`, `system_journal_policy_disabled=true`, `data_threshold_bytes=256`, `system_journal_readable=false`, `user_journal_readable=true`, `cached=true`, and `capability.status="available"`.
  - Confirmed probe cache persisted across a 15-second sampling cycle (`host_metrics.collected_at` advanced from `15:00:24Z` to `15:00:39Z` while `journal_probe.collected_at` remained `15:00:09Z`).
- **Targeted Rollback of This Activation Only:**
  ```bash
  cp -p /home/husain/.local/share/fedora-intelligence/fi-daemon.service.pre-hardening.20261209T150001Z.bak \
    /home/husain/.config/systemd/user/fi-daemon.service
  systemctl --user daemon-reload
  systemctl --user restart fi-daemon.service
  ```

---

## 4. Exact Targeted Rollback Procedure for Full M1-B

1. **Stop, disable, and remove `fi-daemon.service` (unprivileged user scope only):**
   ```bash
   systemctl --user disable --now fi-daemon.service
   rm -f ~/.config/systemd/user/fi-daemon.service
   systemctl --user daemon-reload
   ```
2. **Optional: remove local runtime/SQLite state (only if full cleanup desired):**
   ```bash
   rm -rf /run/user/1000/fedora-intelligence ~/.local/share/fedora-intelligence
   ```
3. **Revert repository changes via Git (returns cleanly to verified M1-A baseline `d7d7c27`):**
   ```bash
   git checkout d7d7c27 -- hermes-plugin/dashboard/plugin_api.py
   # Or inspect/revert specific M1-B commits with `git revert <sha>`
   ```
4. **If rolling back Hermes plugin enablement (targeted only — NEVER overwrite `~/.hermes/config.yaml` blindly):**
   ```bash
   hermes plugins disable fedora-intelligence
   hermes gateway restart
   ```
   All unrelated user plugins (`disk-cleanup`, `hermes-genui`, `hermes-mobile-app-connector`, `security-guidance`) and Hermes settings remain completely untouched.
