# Milestone M1-A — Hermes Operational Setup & Verification Log

**Date (UTC):** `2026-12-09`  
**Stage:** `M1-A` (Strictly Minimal Hermes Desktop Unified Plugin Integration Proof)  
**Hermes Version Verified:** `Hermes Agent v1.0.0+537.g8adc0f9 (2026.9.24)`

---

## 1. Pre-Flight State Recorded (Read-Only)

- **Existing `~/.hermes/plugins/` entries:**
  - `hermes-genui` (`0.4.0`, enabled)
  - `hermes-mobile-app-connector` (`2.0.3`, enabled)
  - `qqbot` (`2.0.1`, enabled)
  - `weixin` (`2.0.2`, enabled)
- **Existing `~/.hermes/desktop-plugins/` entries:**
  - `hermes-genui`
- **Existing `~/.hermes/config.yaml` (`plugins:` section only):**
  - `plugins.enabled`: `["hermes-genui", "hermes-mobile-app-connector", "qqbot", "weixin"]`
  - `plugins.disabled`: `[]`

## 2. Timestamped Configuration Backup

- **Backup Path:** `/home/husain/.hermes/backups/config.yaml.pre-fedora-intelligence.20261209T141302Z.bak`
- **Permissions:** `0600` (`-rw-------`, owner `husain:husain`)
- **SHA-256 (verified identical to source before modification):**
  `10c6cd67456156c96fd8ec3bdc7684c1ad280b693fbcc88bb4038c6ed9043f0c`
- **Backup Purpose:** Diff auditing and emergency disaster recovery only — **never** blindly overwrite `~/.hermes/config.yaml` during rollback.

## 3. Exact Host Changes Performed

1. Created symlink (zero files modified in Hermes core or existing plugins):
   ```bash
   ln -s "/home/husain/Projects/Fedora Intelligence/hermes-plugin" \
     /home/husain/.hermes/plugins/fedora-intelligence
   ```
2. Enabled via Hermes's atomic CLI config writer:
   ```bash
   hermes plugins enable fedora-intelligence
   ```
   Observed diff in `~/.hermes/config.yaml` (ONLY one line added under `plugins.enabled`):
   ```diff
     enabled:
   +    - fedora-intelligence
       - hermes-genui
       - hermes-mobile-app-connector
       - qqbot
       - weixin
   ```
3. Zero changes to `/home/husain/.hermes/hermes-agent/` (Hermes core), zero changes to existing plugins, zero system configuration edits, zero `hermes-gateway.service` restart required (Hermes dynamically mounted `/api/plugins/fedora-intelligence/*` on reload).

## 4. Automated & Live Gateway Verification Results

| Check | Result | Evidence |
|---|---|---|
| Node ESM syntax check (`node --check hermes-plugin/desktop/plugin.js`) | **PASS** | Exit code `0` |
| Isolated contract & read-only unit suite (`tests/unit/test_m1a_plugin_contract.py`) | **PASS** | `6/6` tests passed (manifest parity, 3-specifier import allowlist, zero `POST`/`PUT`/`PATCH`/`DELETE` routes, `GET /ping`, WebSocket `/events`, `plugin_event_name` grammar) |
| Hermes Desktop static admission lint (`hermes_cli/plugin_validate_desktop.py`) | **PASS** | `0` forbidden findings, `0` review warnings |
| Official `hermes plugins validate` | **PASS** | All checks passed (`desktop surface — stays inside the plugin SDK surface`, `security scan — safe`, `no core override`) |
| Official `hermes plugins doctor fedora-intelligence` | **PASS** | `OK: runtime discovery, manifest parsing, import, and registration passed` |
| Unauthenticated `GET /api/plugins/fedora-intelligence/ping` | **PASS (Refused)** | `HTTP 401` |
| Authenticated `POST /api/plugins/fedora-intelligence/ping` | **PASS (Refused)** | `HTTP 404` (structurally read-only) |
| Authenticated `GET /api/plugins/fedora-intelligence/ping` (`X-Hermes-Gateway-Ticket`) | **PASS** | `HTTP 200` `{"ok":true,"plugin":"fedora-intelligence","version":"0.1.0","mode":"read_only","stage":"M1-A",...}` |
| Live WebSocket `ws://127.0.0.1:9120/api/plugins/fedora-intelligence/events` | **PASS** | Received live `{"type":"probe.tick","plugin":"fedora-intelligence","mode":"read_only","seq":1,...}` |
| Live Global Event Bus (`broadcast_plugin_event` → `/api/ws`) | **PASS** | Received live JSON-RPC frame `{"jsonrpc":"2.0","method":"event","params":{"type":"plugin.fedora-intelligence.probe.tick","session_id":"","payload":{...}}}` |

## 5. Targeted Rollback Procedure (Tested & Verified)

**Tested Live During M1-A:**
1. Ran `hermes plugins disable fedora-intelligence` and removed `/home/husain/.hermes/plugins/fedora-intelligence` (and any mirrored `/home/husain/.hermes/desktop-plugins/fedora-intelligence`).
2. **Verified Targeted Config Effect:** `diff` against the backup confirmed **only** the `plugins:` section changed (`fedora-intelligence` removed from `plugins.enabled` and added to `plugins.disabled`; zero unrelated settings altered; all 4 existing plugins remained enabled and untouched).
3. **Verified Immediate API Teardown:** Authenticated `GET /api/plugins/fedora-intelligence/ping` immediately returned `HTTP 404 {"detail":"Plugin not found"}`.
4. **Clean Re-Enable Verified:** Re-creating the symlink and running `hermes plugins enable fedora-intelligence` immediately restored `HTTP 200` on `/api/plugins/fedora-intelligence/ping`.

> **Note for Full Clean Uninstallation (if ever desired without overwriting unrelated `config.yaml` edits):** After `hermes plugins disable fedora-intelligence` and removing the symlink/desktop mirror, remove only the `- fedora-intelligence` item under `plugins.disabled` in `~/.hermes/config.yaml` (never blindly overwrite the whole file with an older backup).
