# Fedora Intelligence

AI-powered intelligence and control layer deeply integrated into **Fedora Workstation**, living natively inside **Hermes Desktop** as a Unified Plugin backed by an independent Fedora-native daemon (`fi-daemon`).

## Core Product Principles

- **Fedora Intelligence lives inside Hermes Desktop.** No standalone GTK or separate desktop application.
- **No Hermes core fork or modifications.** Built strictly against the official `@hermes/plugin-sdk` and Unified Plugin Package contract.
- **Structurally read-only during Milestones 1–3.** Zero OS mutation endpoints, zero arbitrary shell execution, zero unrestricted root access.
- **Independent canonical backend (`fi-daemon`).** Fedora-native telemetry, deterministic health scoring, persistent SQLite history, and strict policy enforcement live in `fi-daemon`; Hermes plugin APIs and MCP adapters are thin transport layers.

## Current Milestone

- **`M1-A` (Complete):** Strictly minimal Hermes Desktop Unified Plugin integration proof (discovery, sidebar nav, embedded route, authenticated read-only API, live server-push event, clean disable/re-enable, and targeted rollback).
- **`M1-B` (Complete — Awaiting Review Before M1-C):** Independent unprivileged `fi-daemon` (`systemd --user`), hardened AF_UNIX (`0600`) + Session D-Bus (`io.fedoraintelligence.Daemon1`) dual IPC over one canonical read-only service layer, SQLite WAL persistence with versioned migrations, minimal initial read-only collectors (`host_metrics`, `systemd_probe`, `journal_probe`), and thin read-only Hermes `plugin_api.py` proxy.
