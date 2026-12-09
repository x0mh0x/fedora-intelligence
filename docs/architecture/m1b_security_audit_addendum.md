# M1-B Security Audit Addendum — Journal Access & `wheel` Privilege Boundary

**Document Type:** Architecture Security Addendum (Milestone `M1-B` Hardening)  
**Audit Date:** `2026-12-09`  
**Audited Host Scope:** Lenovo ThinkPad X1 Carbon Gen 5 · Fedora Linux 45 (Workstation Edition) · `systemd 262.2` · `polkit 127` · `python3-systemd 236`

> [!NOTE]
> **Scope Disclaimer:** The permission chains, POSIX ACLs, group memberships, and Polkit rules recorded below were directly verified on this audited Fedora Workstation 45 installation. Other Fedora releases, spins, Atomic editions, or administrator-customized installations may ship different Polkit rules, ACL defaults, or group configurations.

---

## 1. Verified Inherited `wheel` Supplementary-Group Behavior

On this Fedora Workstation 45 host:
- The user account `husain` (`uid=1000`, `gid=1000`) is a member of `wheel` (`gid=10`) in `/etc/group` (`wheel:x:10:husain`; `systemd-journal:x:190:` and `adm:x:4:` have no members).
- `user@1000.service` (`systemd --user`) inherits `Groups: 10 1000` with `CapEff=0x800000000` (`cap_wake_alarm` only; **no `CAP_SETGID`**).
- Consequently, every unprivileged `systemd --user` service (including `fi-daemon.service` and `hermes-gateway.service`) automatically inherits `Groups: 10 1000` from the user manager.
- `fi-daemon.service` runs with `CapEff=0`, `CapPrm=0`, `NoNewPrivs=1`, `Seccomp=2`, and refuses to start if `os.geteuid() == 0`. However, an unprivileged `systemd --user` service **cannot** invoke `setgroups(2)` to strip `wheel` (`gid=10`) without `CAP_SETGID`, and `systemd.exec(5)` documents that `SupplementaryGroups=` only extends (never strips) `/etc/group` membership.

---

## 2. Exact Fedora 45 Journal ACL Permission Chain (Verified on Host)

Configured by `/usr/lib/tmpfiles.d/systemd.conf` (lines 24–34):
1. `/var/log/journal` (`drwxr-sr-x+`, `root:systemd-journal`, `2755`) — POSIX ACLs grant `group:adm:r-x`, `group:wheel:r-x`, `other::r-x`.
2. `/var/log/journal/<machine-id>` (`drwxr-sr-x+`, `root:systemd-journal`, `2755`) — inherits the same POSIX ACLs.
3. `/var/log/journal/<machine-id>/system.journal` (`-rw-r-----+`, `root:systemd-journal`, `0640`):
   - `user::rw-`
   - `group::r-x` (`#effective:r--`, group `systemd-journal`, GID `190`)
   - `group:adm:r--` (GID `4`)
   - `group:wheel:r--` (GID `10`) ← **sole permission granting system journal reads on this host**
   - `other::---`
4. `/var/log/journal/<machine-id>/user-1000.journal` (`-rw-r-----+`, `root:systemd-journal`):
   - Explicitly includes **`user:husain:r--`**, granting user-session journal reads directly to UID `1000` independently of `wheel`, `adm`, or `systemd-journal`.
5. `/run/systemd/io.systemd.JournalAccess` (`srw-rw-r--`, `root:systemd-journal`):
   - Denied (`Permission denied`) to `wheel`; restricted to `root` and `systemd-journal` (`gid=190`).

---

## 3. Kernel Process Credentials vs. Polkit UID/Group Evaluation

A critical Linux security boundary distinction verified during this audit:
- **Kernel filesystem ACL checks** (such as reading `system.journal`) evaluate the calling process's kernel supplementary groups (`Groups:` in `/proc/<pid>/status`).
- **Polkit (`polkitd`) authorization checks** (`subject.isInGroup("wheel")`) evaluate **NSS / `/etc/group` membership for the caller's UID**, not solely the process's kernel supplementary group vector.
- **Why `NoNewPrivs=1` does NOT eliminate Polkit authority:** `NoNewPrivs=1` prevents a process from gaining privileges via `execve` of setuid/setgid binaries (`sudo`, `pkexec`) or file capabilities. It does **not** prevent a `uid=1000` process from issuing D-Bus method calls to root-owned system daemons (`dnf5daemon`, `firewalld`, `NetworkManager`, `flatpak`, `fwupd`, `boltd`), which ask `polkitd` to authorize `uid=1000`.

### Verified Passwordless Polkit Rules for `wheel` on This Fedora 45 Installation

Inspection of `/usr/share/polkit-1/rules.d/` confirmed that for an active, local `wheel` user (`subject.active && subject.local && subject.isInGroup("wheel")`), the following rules return **`polkit.Result.YES` (no password prompt)** on this installation:

| Rule File | Passwordless Actions Granted to Local Active `wheel` Users |
|---|---|
| `/usr/share/polkit-1/rules.d/org.rpm.dnf.v0.rules` | `org.rpm.dnf.v0.rpm.execute_trusted_transaction`, `org.rpm.dnf.v0.rpm.Repo.confirm_key` |
| `/usr/share/polkit-1/rules.d/org.fedoraproject.FirewallD1.desktop.rules.choice` | `org.fedoraproject.FirewallD1.{config,direct,ipset,policy,zone}` |
| `/usr/share/polkit-1/rules.d/org.freedesktop.NetworkManager.rules` | `org.freedesktop.NetworkManager.settings.modify.system` |
| `/usr/share/polkit-1/rules.d/org.freedesktop.Flatpak.rules` | `org.freedesktop.Flatpak.{app-install,runtime-install,app-uninstall,runtime-uninstall,modify-repo}` |
| `/usr/share/polkit-1/rules.d/org.freedesktop.fwupd.rules` | `org.freedesktop.fwupd.update-internal` |
| `/usr/share/polkit-1/rules.d/org.freedesktop.bolt.rules` | `org.freedesktop.bolt.{enroll,authorize,manage}` |

**Architectural Implication for Phase 4+:** Phase 4 controlled operations must **never** assume that delegating to a Polkit-protected D-Bus daemon will automatically trigger an interactive password modal on Fedora Workstation `wheel` accounts. Explicit in-application human confirmation, strict allowlists, and (where required) dedicated non-`wheel` service identities or explicit Polkit policy review remain mandatory.

---

## 4. Hardening Decision: `journal_scope="user_only"` by Default (Alternative C)

To enforce strict data minimization and least privilege within the unprivileged `systemd --user` architecture:

1. **Default Policy (`FI_JOURNAL_SCOPE=user_only`):**
   - `fi-daemon` reads **only** the current user's journal (`CURRENT_USER`) and **never opens `SYSTEM_ONLY` journal files**.
   - System journal is explicitly reported as disabled by policy (`system_journal_policy_disabled=true`, `unavailable_features=["system_journal"]`) while keeping `journal_probe` healthy (`status="available"`) when user-journal access succeeds.
2. **Explicit Opt-In (`FI_JOURNAL_SCOPE=auto`):**
   - Preserves read-only capability detection and graceful degradation without ever modifying group membership or permissions.
   - Invalid `FI_JOURNAL_SCOPE` values are rejected strictly via Pydantic validation (never silently coerced).
3. **Payload Minimization (`reader.data_threshold = 256`):**
   - Verified supported by Fedora 45's `python3-systemd 236` / `libsystemd 262.2` (default `65536` bytes → capped to `256` bytes before `seek_tail()`/`get_previous()`).
   - Collector extracts only entry counts and `_BOOT_ID`; `MESSAGE` and arbitrary payloads are never retained or forwarded.
4. **Probe Caching (`FI_JOURNAL_PROBE_INTERVAL_SECONDS=300`, bounds `15..3600`):**
   - Prevents reopening journal files on every 15-second sampling cycle; refreshes only upon interval expiration or explicit invalidation, and never pins transient probe errors.
5. **Narrower Permission Guidance:**
   - Fedora Intelligence never recommends adding users to `wheel` for log visibility; where system journal access is unavailable under `auto`, guidance identifies `systemd-journal` as the narrower conventional group.

---

## 5. Future M5 Option: Split System Telemetry Helper (`User=fedora-intelligence`)

When packaging Fedora Intelligence as a native Fedora RPM in Milestone 5, an optional **split-service least-privilege architecture** can be introduced to eliminate `wheel` completely from system-level observation:

- **System Telemetry Helper (`fi-sys-collector.service`, system scope):**
  - Dedicated unprivileged system account (`User=fedora-intelligence`, **not** in `wheel`), `SupplementaryGroups=systemd-journal` (GID `190`), `CapabilityBoundingSet=`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_UNIX`.
  - Eliminates both `wheel` ACL reach and `wheel` Polkit authorization, and establishes a true cross-UID boundary between `hermes-gateway` (`uid=1000`) and system observation.
- **User Session Service (`fi-daemon.service`, user scope):**
  - Retains direct access to user-session D-Bus (`io.fedoraintelligence.Daemon1`, `user@1000.service` units like `hermes-gateway.service`), `user-<uid>.journal`, and `oo7-daemon` (`org.freedesktop.secrets`).

### Trade-Offs of Splitting System and User Telemetry Services

| Dimension | Single `systemd --user` Service (M1–M4) | Split System + User Services (M5 Optional) |
|---|---|---|
| **Install / Dev Friction** | Zero root / zero `sudo`; clean user rollback | Requires RPM / root installation (`sysusers.d`, system unit) |
| **`wheel` / Polkit Isolation** | Shares `uid=1000` (and its `wheel` Polkit scope) | System collector has zero `wheel` and zero `uid=1000` Polkit reach |
| **Sandboxing Strength** | User-manager hardening (`NoNewPrivs`, `UMask=0077`) | Full mount/home/kernel sandboxing (`ProtectSystem=strict`, `ProtectHome=yes`) |
| **Memory & Complexity** | Single process (~25 MiB cgroup memory), simple IPC | Two processes (~40–50 MiB total), extra system-to-user AF_UNIX bridge & ACL management |
