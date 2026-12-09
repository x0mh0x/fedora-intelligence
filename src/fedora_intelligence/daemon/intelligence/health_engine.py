"""Offline deterministic health & assessment engine for Fedora Intelligence (M1-C3).

Architectural invariants:
- 100% deterministic for identical inputs; zero LLM calls, zero network calls.
- Explicit rule provenance and confidence/data-quality awareness.
- Missing or unavailable observations are NEVER silently classified as healthy.
- Ordinary informational observations (Hermes 9120, zero fan RPM in auto mode,
  threshold-controlled battery charging pause, permission-limited AVC/Snapper/process
  attribution, historical NVMe media errors alone) are NEVER escalated to incidents
  or critical alerts.
- PSI incident thresholds remain disabled by default until calibrated.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fedora_intelligence.common.models import utc_now
from fedora_intelligence.common.models_m1c3 import (
    ALL_DOMAINS,
    SEVERITY_RANK,
    ConfidenceLevel,
    DomainHealthAssessment,
    DomainName,
    HealthFinding,
    HealthSeverity,
    NormalizedObservation,
    SystemHealthAssessment,
)
from fedora_intelligence.daemon.intelligence.normalizer import make_fingerprint


def _max_severity(severities: list[HealthSeverity]) -> HealthSeverity:
    known = [s for s in severities if s != "unknown"]
    if not known:
        return "unknown"
    return max(known, key=lambda s: SEVERITY_RANK[s])


def _min_confidence(levels: list[ConfidenceLevel]) -> ConfidenceLevel:
    order = {"low": 0, "medium": 1, "high": 2}
    if not levels:
        return "low"
    return min(levels, key=lambda c: order[c])


class HealthEngine:
    """Deterministic rule evaluator producing domain and overall system health assessments."""

    def __init__(self, *, enable_psi_thresholds: bool = False) -> None:
        self._enable_psi_thresholds = enable_psi_thresholds

    @property
    def enable_psi_thresholds(self) -> bool:
        return self._enable_psi_thresholds

    def evaluate(
        self,
        observations: list[NormalizedObservation],
        *,
        evaluated_at: datetime | None = None,
        active_incident_count: int = 0,
    ) -> SystemHealthAssessment:
        now = evaluated_at or utc_now()
        by_domain: dict[DomainName, list[NormalizedObservation]] = {d: [] for d in ALL_DOMAINS}
        for obs in observations:
            by_domain[obs.domain].append(obs)

        assessments: dict[DomainName, DomainHealthAssessment] = {
            "hardware": self._eval_hardware(by_domain["hardware"], now),
            "power": self._eval_power(by_domain["power"], now),
            "storage": self._eval_storage(by_domain["storage"], now),
            "network": self._eval_network(by_domain["network"], now),
            "security": self._eval_security(by_domain["security"], now),
            "services": self._eval_services(by_domain["services"], now),
        }

        domain_severities = [a.severity for a in assessments.values()]
        if all(s == "unknown" for s in domain_severities):
            overall: HealthSeverity = "unknown"
        else:
            overall = _max_severity(domain_severities)

        non_unknown_conf = [a.confidence for a in assessments.values() if a.severity != "unknown"]
        overall_conf = _min_confidence(non_unknown_conf) if non_unknown_conf else "low"

        degraded_domains = [
            f"{d}={a.severity}"
            for d, a in assessments.items()
            if a.severity in {"attention", "warning", "critical"}
        ]
        unknown_domains = [d for d, a in assessments.items() if a.severity == "unknown"]
        if degraded_domains:
            summary = f"System health is {overall} ({', '.join(degraded_domains)})"
        elif unknown_domains and len(unknown_domains) == len(ALL_DOMAINS):
            summary = "System health is unknown (no domain observations available yet)"
        elif unknown_domains:
            summary = f"System health is {overall} (partial visibility: unknown {', '.join(unknown_domains)})"
        else:
            summary = "All monitored Fedora Intelligence domains are healthy"

        return SystemHealthAssessment(
            evaluated_at=now,
            overall_severity=overall,
            confidence=overall_conf,
            psi_thresholds_enabled=self._enable_psi_thresholds,
            domains=assessments,
            active_incident_count=active_incident_count,
            summary=summary,
        )

    # ------------------------------------------------------------------
    # Domain Evaluators
    # ------------------------------------------------------------------

    def _eval_hardware(self, obs_list: list[NormalizedObservation], now: datetime) -> DomainHealthAssessment:
        findings: list[HealthFinding] = []
        notes: list[str] = []
        usable = [o for o in obs_list if o.availability == "available" and o.value is not None]
        stale = any(o.freshness.stale for o in obs_list)
        if stale:
            notes.append("Hardware observations contain stale data")

        for obs in obs_list:
            if obs.feature == "cpu_package_temp":
                if obs.availability != "available" or not isinstance(obs.value, (int, float)):
                    notes.append(
                        f"CPU package temperature unavailable ({obs.availability}): "
                        f"{obs.availability_reason or 'no reading'}"
                    )
                    continue
                temp = float(obs.value)
                if temp >= 95.0:
                    findings.append(
                        self._finding(
                            rule_id="hw.cpu_temp.critical",
                            domain="hardware",
                            severity="critical",
                            is_incident_candidate=True,
                            title=f"Critical CPU package temperature ({temp:.1f}°C)",
                            explanation=(
                                f"CPU package temperature reached {temp:.1f}°C (threshold >= 95.0°C)."
                            ),
                            subject="cpu_package_temp",
                            obs=obs,
                            evidence={"temp_c": temp, "threshold_c": 95.0},
                        )
                    )
                elif temp >= 85.0:
                    findings.append(
                        self._finding(
                            rule_id="hw.cpu_temp.warning",
                            domain="hardware",
                            severity="warning",
                            is_incident_candidate=True,
                            title=f"High CPU package temperature ({temp:.1f}°C)",
                            explanation=(
                                f"CPU package temperature reached {temp:.1f}°C (threshold >= 85.0°C)."
                            ),
                            subject="cpu_package_temp",
                            obs=obs,
                            evidence={"temp_c": temp, "threshold_c": 85.0},
                        )
                    )
                elif temp >= 78.0:
                    findings.append(
                        self._finding(
                            rule_id="hw.cpu_temp.elevated",
                            domain="hardware",
                            severity="attention",
                            is_incident_candidate=False,
                            title=f"Elevated CPU package temperature ({temp:.1f}°C)",
                            explanation=(
                                f"CPU package temperature is warm at {temp:.1f}°C; monitoring only."
                            ),
                            subject="cpu_package_temp",
                            obs=obs,
                            evidence={"temp_c": temp, "threshold_c": 78.0},
                        )
                    )
            elif obs.feature == "fan_telemetry" and isinstance(obs.value, list):
                # Fan RPM == 0 under automatic thermal control is valid, never a fault.
                if any(
                    isinstance(f, dict) and f.get("rpm") == 0 and f.get("level") == "auto" for f in obs.value
                ):
                    notes.append("Fan idle at 0 RPM under automatic thermal control (normal)")
            elif obs.feature == "discrete_gpu" and obs.availability == "not_detected":
                notes.append("No discrete GPU detected (integrated graphics only)")

        return self._finalize_domain("hardware", obs_list, usable, findings, notes, stale, now)

    def _eval_power(self, obs_list: list[NormalizedObservation], now: datetime) -> DomainHealthAssessment:
        findings: list[HealthFinding] = []
        notes: list[str] = []
        usable = [o for o in obs_list if o.availability == "available" and o.value is not None]
        stale = any(o.freshness.stale for o in obs_list)
        if stale:
            notes.append("Power observations contain stale data")

        for obs in obs_list:
            if obs.feature == "battery_charge":
                if obs.availability == "not_detected":
                    notes.append("No battery detected on this system")
                    continue
                if obs.availability != "available" or not isinstance(obs.value, dict):
                    notes.append(f"Battery charge telemetry unavailable ({obs.availability})")
                    continue
                pct = obs.value.get("percentage")
                on_ac = obs.value.get("on_ac_power")
                charge_state = obs.value.get("charge_state")
                thresh_pause = bool(obs.value.get("threshold_controlled_pause"))

                if thresh_pause or charge_state == "threshold_controlled":
                    findings.append(
                        self._finding(
                            rule_id="power.battery.threshold_controlled",
                            domain="power",
                            severity="info",
                            is_incident_candidate=False,
                            title="Battery charging paused by configured threshold",
                            explanation=(
                                f"Battery at {pct}% is intentionally held between configured charge "
                                f"thresholds ({obs.value.get('charge_start_threshold')}-"
                                f"{obs.value.get('charge_end_threshold')}%) while on AC power."
                            ),
                            subject="battery_charge_threshold",
                            obs=obs,
                            evidence=dict(obs.value),
                        )
                    )

                if on_ac is False and isinstance(pct, (int, float)):
                    if pct <= 10.0:
                        findings.append(
                            self._finding(
                                rule_id="power.battery.critical_low",
                                domain="power",
                                severity="critical",
                                is_incident_candidate=True,
                                title=f"Battery critically low ({pct:.0f}%)",
                                explanation=(
                                    f"Battery charge dropped to {pct:.0f}% while running on battery power."
                                ),
                                subject="battery_low_charge",
                                obs=obs,
                                evidence={"percentage": pct, "on_ac_power": False},
                            )
                        )
                    elif pct <= 20.0:
                        findings.append(
                            self._finding(
                                rule_id="power.battery.low",
                                domain="power",
                                severity="warning",
                                is_incident_candidate=True,
                                title=f"Battery low ({pct:.0f}%)",
                                explanation=(
                                    f"Battery charge is at {pct:.0f}% while running on battery power."
                                ),
                                subject="battery_low_charge",
                                obs=obs,
                                evidence={"percentage": pct, "on_ac_power": False},
                            )
                        )

            elif obs.feature == "battery_health" and obs.availability == "available":
                if not isinstance(obs.value, dict):
                    continue
                health_pct = obs.value.get("health_percent")
                cycles = obs.value.get("cycle_count")
                if isinstance(health_pct, (int, float)):
                    if health_pct < 50.0:
                        findings.append(
                            self._finding(
                                rule_id="power.battery.wear_high",
                                domain="power",
                                severity="warning",
                                is_incident_candidate=True,
                                title=f"Significant battery wear ({health_pct:.1f}% design capacity)",
                                explanation=(
                                    f"Battery full-charge capacity is {health_pct:.1f}% of original design "
                                    f"capacity ({cycles} cycles); distinct from immediate charge level."
                                ),
                                subject="battery_wear",
                                obs=obs,
                                evidence={"health_percent": health_pct, "cycle_count": cycles},
                            )
                        )
                    elif health_pct < 70.0:
                        findings.append(
                            self._finding(
                                rule_id="power.battery.wear_moderate",
                                domain="power",
                                severity="attention",
                                is_incident_candidate=False,
                                title=f"Moderate battery wear ({health_pct:.1f}% design capacity)",
                                explanation=(
                                    f"Battery retains {health_pct:.1f}% of design capacity "
                                    f"({cycles} cycles); expected aging, not an immediate fault."
                                ),
                                subject="battery_wear",
                                obs=obs,
                                evidence={"health_percent": health_pct, "cycle_count": cycles},
                            )
                        )

        return self._finalize_domain("power", obs_list, usable, findings, notes, stale, now)

    def _eval_storage(self, obs_list: list[NormalizedObservation], now: datetime) -> DomainHealthAssessment:
        findings: list[HealthFinding] = []
        notes: list[str] = []
        usable = [o for o in obs_list if o.availability == "available" and o.value is not None]
        stale = any(o.freshness.stale for o in obs_list)
        if stale:
            notes.append("Storage observations contain stale data")

        for obs in obs_list:
            if obs.feature.startswith("mount_usage:") and obs.availability == "available":
                if not isinstance(obs.value, dict):
                    continue
                mp = str(obs.value.get("mountpoint", obs.feature))
                used_pct = obs.value.get("used_percent")
                if isinstance(used_pct, (int, float)):
                    if used_pct >= 95.0:
                        findings.append(
                            self._finding(
                                rule_id="storage.mount.critical_full",
                                domain="storage",
                                severity="critical",
                                is_incident_candidate=True,
                                title=f"Filesystem {mp} critically full ({used_pct:.1f}%)",
                                explanation=f"Mountpoint {mp} has reached {used_pct:.1f}% utilization.",
                                subject=f"mount:{mp}",
                                obs=obs,
                                evidence={"mountpoint": mp, "used_percent": used_pct},
                            )
                        )
                    elif used_pct >= 85.0:
                        findings.append(
                            self._finding(
                                rule_id="storage.mount.warning_high",
                                domain="storage",
                                severity="warning",
                                is_incident_candidate=True,
                                title=f"Filesystem {mp} space running low ({used_pct:.1f}%)",
                                explanation=f"Mountpoint {mp} is at {used_pct:.1f}% utilization.",
                                subject=f"mount:{mp}",
                                obs=obs,
                                evidence={"mountpoint": mp, "used_percent": used_pct},
                            )
                        )

            elif obs.feature.startswith("nvme_smart:"):
                if obs.availability != "available" or not isinstance(obs.value, dict):
                    notes.append(f"NVMe SMART telemetry unavailable ({obs.availability})")
                    continue
                smart_val = obs.value.get("smart")
                smart: dict[str, Any] = smart_val if isinstance(smart_val, dict) else {}
                health_val = obs.value.get("health")
                health: dict[str, Any] = health_val if isinstance(health_val, dict) else {}
                model = str(obs.value.get("model") or obs.feature)
                cls = str(health.get("classification", "unknown"))

                if cls == "critical":
                    findings.append(
                        self._finding(
                            rule_id="storage.nvme.critical",
                            domain="storage",
                            severity="critical",
                            is_incident_candidate=True,
                            title=f"Critical NVMe health condition on {model}",
                            explanation=(
                                "; ".join(health.get("notes") or [])
                                or "NVMe critical warning, spare exhaustion, or severe wear detected."
                            ),
                            subject=obs.feature,
                            obs=obs,
                            evidence={"smart": smart, "health": health},
                        )
                    )
                elif cls == "warning":
                    findings.append(
                        self._finding(
                            rule_id="storage.nvme.warning",
                            domain="storage",
                            severity="warning",
                            is_incident_candidate=True,
                            title=f"NVMe health warning on {model}",
                            explanation=(
                                "; ".join(health.get("notes") or [])
                                or "NVMe high wear or elevated operating temperature detected."
                            ),
                            subject=obs.feature,
                            obs=obs,
                            evidence={"smart": smart, "health": health},
                        )
                    )
                elif cls == "attention":
                    # Conservative M1-C1/C3 rule: historical media_errors alone is attention, NOT critical!
                    findings.append(
                        self._finding(
                            rule_id="storage.nvme.historical_errors",
                            domain="storage",
                            severity="attention",
                            is_incident_candidate=False,
                            title=f"Historical NVMe SMART error counter present on {model}",
                            explanation=(
                                "; ".join(health.get("notes") or [])
                                or "Nonzero historical NVMe media/error counter preserved for monitoring; "
                                "not classified as critical without active warning flags or spare exhaustion."
                            ),
                            subject=obs.feature,
                            obs=obs,
                            evidence={"smart": smart, "health": health},
                        )
                    )

            elif (
                obs.feature in {"snapper_snapshots", "btrfs_chunk_detail"}
                and obs.availability != "available"
            ):
                notes.append(
                    f"{obs.feature} is {obs.availability}: "
                    f"{obs.availability_reason or 'unprivileged visibility limit'}"
                )

        return self._finalize_domain("storage", obs_list, usable, findings, notes, stale, now)

    def _eval_network(self, obs_list: list[NormalizedObservation], now: datetime) -> DomainHealthAssessment:
        findings: list[HealthFinding] = []
        notes: list[str] = []
        usable = [o for o in obs_list if o.availability == "available" and o.value is not None]
        stale = any(o.freshness.stale for o in obs_list)
        if stale:
            notes.append("Network observations contain stale data")

        for obs in obs_list:
            if obs.feature == "network_connectivity":
                if obs.availability != "available" or not isinstance(obs.value, dict):
                    notes.append(f"NetworkManager telemetry unavailable ({obs.availability})")
                    continue
                nm_state = obs.value.get("state")
                nm_conn = obs.value.get("connectivity")
                if nm_state == "disconnected" or nm_conn == "none":
                    findings.append(
                        self._finding(
                            rule_id="network.connectivity.offline",
                            domain="network",
                            severity="warning",
                            is_incident_candidate=True,
                            title="NetworkManager reports no active connectivity",
                            explanation=f"NetworkManager state={nm_state}, connectivity={nm_conn}.",
                            subject="network_connectivity",
                            obs=obs,
                            evidence=dict(obs.value),
                        )
                    )
                elif nm_conn in {"limited", "portal"}:
                    findings.append(
                        self._finding(
                            rule_id="network.connectivity.limited",
                            domain="network",
                            severity="attention",
                            is_incident_candidate=False,
                            title=f"Network connectivity is {nm_conn}",
                            explanation=f"NetworkManager connectivity state is {nm_conn}.",
                            subject="network_connectivity",
                            obs=obs,
                            evidence=dict(obs.value),
                        )
                    )

            elif obs.feature == "dns_status":
                if obs.availability != "available" or not isinstance(obs.value, dict):
                    notes.append(f"systemd-resolved telemetry unavailable ({obs.availability})")
                elif not obs.value.get("service_available"):
                    findings.append(
                        self._finding(
                            rule_id="network.dns.unavailable",
                            domain="network",
                            severity="warning",
                            is_incident_candidate=True,
                            title="Local DNS resolver (systemd-resolved) unavailable",
                            explanation="systemd-resolved service is not reporting active DNS configuration.",
                            subject="dns_status",
                            obs=obs,
                            evidence=dict(obs.value),
                        )
                    )

            elif obs.feature == "firewall_status":
                if obs.availability == "permission_limited":
                    notes.append("FirewallD inspection is permission-limited")
                elif obs.availability != "available" or not isinstance(obs.value, dict):
                    notes.append(f"FirewallD status unavailable ({obs.availability})")
                elif not obs.value.get("running"):
                    findings.append(
                        self._finding(
                            rule_id="network.firewall.inactive",
                            domain="network",
                            severity="warning",
                            is_incident_candidate=True,
                            title="FirewallD is not running",
                            explanation="Local FirewallD daemon is reported inactive.",
                            subject="firewall_status",
                            obs=obs,
                            evidence=dict(obs.value),
                        )
                    )

            elif obs.feature.startswith("listener:") and isinstance(obs.value, dict):
                cls = obs.value.get("classification")
                if cls == "known_expected_application":
                    findings.append(
                        self._finding(
                            rule_id="network.listener.known_expected",
                            domain="network",
                            severity="info",
                            is_incident_candidate=False,
                            title=(
                                f"Expected application listener: "
                                f"{obs.value.get('application_label') or obs.feature}"
                            ),
                            explanation=(
                                "Known expected application endpoint; wildcard bind alone is informational "
                                "and external internet reachability is not verified."
                            ),
                            subject=obs.feature,
                            obs=obs,
                            evidence={
                                "port": obs.value.get("port"),
                                "bind_address": obs.value.get("bind_address"),
                                "firewall_permitted_zones": obs.value.get("firewall_permitted_zones"),
                                "external_reachability_verified": False,
                            },
                        )
                    )
                elif (
                    cls == "unidentified_listener"
                    and obs.value.get("is_wildcard_bind") is True
                    and obs.value.get("firewall_permits_port") is True
                ):
                    findings.append(
                        self._finding(
                            rule_id="network.listener.unidentified_wildcard",
                            domain="network",
                            severity="attention",
                            is_incident_candidate=True,
                            title=(
                                f"Unidentified wildcard listener on "
                                f"{obs.value.get('protocol')}:{obs.value.get('port')}"
                            ),
                            explanation=(
                                f"An unidentified process binds {obs.value.get('bind_address')}:"
                                f"{obs.value.get('port')} and local FirewallD zones "
                                f"{obs.value.get('firewall_permitted_zones')} permit the port "
                                "(external reachability not verified)."
                            ),
                            subject=obs.feature,
                            obs=obs,
                            evidence={
                                "protocol": obs.value.get("protocol"),
                                "port": obs.value.get("port"),
                                "firewall_permitted_zones": obs.value.get("firewall_permitted_zones"),
                                "potential_interfaces": obs.value.get("potential_interfaces"),
                                "external_reachability_verified": False,
                            },
                        )
                    )
                elif cls == "permission_limited_listener":
                    notes.append(
                        f"Process attribution for {obs.value.get('protocol')}:{obs.value.get('port')} "
                        "is permission-limited (owned by another UID)"
                    )

        return self._finalize_domain("network", obs_list, usable, findings, notes, stale, now)

    def _eval_security(self, obs_list: list[NormalizedObservation], now: datetime) -> DomainHealthAssessment:
        findings: list[HealthFinding] = []
        notes: list[str] = []
        usable = [o for o in obs_list if o.availability == "available" and o.value is not None]
        stale = any(o.freshness.stale for o in obs_list)
        if stale:
            notes.append("Security observations contain stale data")

        for obs in obs_list:
            if obs.feature == "selinux_status":
                if obs.availability != "available" or not isinstance(obs.value, dict):
                    notes.append(f"SELinux status unavailable ({obs.availability})")
                    continue
                mode = obs.value.get("mode")
                configured = obs.value.get("configured_mode")
                if mode == "disabled":
                    findings.append(
                        self._finding(
                            rule_id="security.selinux.disabled",
                            domain="security",
                            severity="critical",
                            is_incident_candidate=True,
                            title="SELinux is disabled",
                            explanation=(
                                f"Observed SELinux mode is 'disabled' (configured_mode={configured})."
                            ),
                            subject="selinux_mode",
                            obs=obs,
                            evidence={"mode": mode, "configured_mode": configured},
                        )
                    )
                elif mode == "permissive":
                    findings.append(
                        self._finding(
                            rule_id="security.selinux.permissive",
                            domain="security",
                            severity="warning",
                            is_incident_candidate=True,
                            title="SELinux is in permissive mode",
                            explanation=(
                                f"Observed SELinux mode is 'permissive' (configured_mode={configured}); "
                                "policy violations are logged rather than enforced."
                            ),
                            subject="selinux_mode",
                            obs=obs,
                            evidence={"mode": mode, "configured_mode": configured},
                        )
                    )
                elif mode == "enforcing" and configured and configured != "enforcing":
                    findings.append(
                        self._finding(
                            rule_id="security.selinux.config_drift",
                            domain="security",
                            severity="attention",
                            is_incident_candidate=False,
                            title=f"SELinux config drift (observed enforcing, configured {configured})",
                            explanation=(
                                "Runtime SELinux is enforcing while /etc/selinux/config "
                                f"specifies '{configured}'."
                            ),
                            subject="selinux_config_drift",
                            obs=obs,
                            evidence={"mode": mode, "configured_mode": configured},
                        )
                    )

            elif obs.feature == "audit_avc_visibility":
                # Permission-limited AVC visibility is NEVER treated as 0 AVCs and NEVER an incident.
                notes.append(
                    f"Audit/AVC record visibility is {obs.availability} "
                    f"(avc_record_count=null, journal_scope="
                    f"{obs.value.get('journal_scope') if isinstance(obs.value, dict) else 'user_only'})"
                )

        return self._finalize_domain("security", obs_list, usable, findings, notes, stale, now)

    def _eval_services(self, obs_list: list[NormalizedObservation], now: datetime) -> DomainHealthAssessment:
        findings: list[HealthFinding] = []
        notes: list[str] = []
        usable = [o for o in obs_list if o.availability == "available" and o.value is not None]
        stale = any(o.freshness.stale for o in obs_list)
        if stale:
            notes.append("Services observations contain stale data")

        failed_unit_obs = [
            o for o in obs_list if o.feature.startswith("systemd_failed_unit:") and isinstance(o.value, dict)
        ]

        for obs in obs_list:
            if obs.feature.startswith("systemd_manager:") and obs.availability != "available":
                notes.append(f"{obs.feature} unavailable ({obs.availability})")
            elif obs.feature == "process_attribution" and obs.availability == "permission_limited":
                notes.append("Other-UID service process attribution is permission-limited (normal)")

        for f_obs in failed_unit_obs:
            val = f_obs.value
            if not isinstance(val, dict):
                continue
            u_name = str(val.get("name", f_obs.feature))
            scope = str(val.get("scope", "system"))
            findings.append(
                self._finding(
                    rule_id=f"services.{scope}.unit_failed",
                    domain="services",
                    severity="warning",
                    is_incident_candidate=True,
                    title=f"Failed systemd {scope} unit: {u_name}",
                    explanation=(
                        f"Unit {u_name} ({scope} manager) is in active_state={val.get('active_state')}, "
                        f"sub_state={val.get('sub_state')}."
                    ),
                    subject=f"{scope}:{u_name}",
                    obs=f_obs,
                    evidence={
                        "unit": u_name,
                        "scope": scope,
                        "active_state": val.get("active_state"),
                        "sub_state": val.get("sub_state"),
                    },
                )
            )

        # If manager reports failed_count > 0 even when individual unit entries weren't expanded
        if not failed_unit_obs:
            for obs in obs_list:
                if obs.feature.startswith("systemd_manager:") and isinstance(obs.value, dict):
                    fc = obs.value.get("failed_count")
                    scope = str(obs.value.get("scope", "system"))
                    if isinstance(fc, int) and fc > 0:
                        findings.append(
                            self._finding(
                                rule_id=f"services.{scope}.failed_units_present",
                                domain="services",
                                severity="critical" if fc >= 5 else "warning",
                                is_incident_candidate=True,
                                title=f"{fc} failed systemd {scope} unit(s)",
                                explanation=f"systemd {scope} manager reports {fc} failed unit(s).",
                                subject=f"{scope}:failed_units",
                                obs=obs,
                                evidence={"scope": scope, "failed_count": fc},
                            )
                        )

        return self._finalize_domain("services", obs_list, usable, findings, notes, stale, now)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _finding(
        *,
        rule_id: str,
        domain: DomainName,
        severity: HealthSeverity,
        is_incident_candidate: bool,
        title: str,
        explanation: str,
        subject: str,
        obs: NormalizedObservation,
        evidence: dict[str, Any],
    ) -> HealthFinding:
        return HealthFinding(
            rule_id=rule_id,
            domain=domain,
            severity=severity,
            is_incident_candidate=is_incident_candidate,
            title=title,
            explanation=explanation,
            fingerprint=make_fingerprint(rule_id, domain, subject),
            correlation_key=obs.correlation_key,
            observation_ids=[obs.observation_id],
            confidence=obs.confidence,
            provenance=obs.provenance,
            evidence=evidence,
        )

    @staticmethod
    def _finalize_domain(
        domain: DomainName,
        all_obs: list[NormalizedObservation],
        usable_obs: list[NormalizedObservation],
        findings: list[HealthFinding],
        notes: list[str],
        stale: bool,
        now: datetime,
    ) -> DomainHealthAssessment:
        # Deduplicate findings by (rule_id, fingerprint) deterministically
        deduped: list[HealthFinding] = []
        seen_fp: set[str] = set()
        for f in findings:
            key = f"{f.rule_id}|{f.fingerprint}"
            if key not in seen_fp:
                seen_fp.add(key)
                deduped.append(f)

        if not usable_obs and not deduped:
            return DomainHealthAssessment(
                domain=domain,
                severity="unknown",
                evaluated_at=now,
                confidence="low",
                stale=stale,
                data_quality_notes=notes or [f"No available {domain} observations"],
                findings=[],
                observation_count=len(all_obs),
                summary=f"{domain} health is unknown (no available telemetry)",
            )

        sev: HealthSeverity = _max_severity([f.severity for f in deduped]) if deduped else "healthy"
        if sev == "info":
            # Purely informational observations (e.g. threshold pause or Hermes 9120) do not degrade health.
            sev = "healthy"

        conf = _min_confidence([o.confidence for o in usable_obs]) if usable_obs else "low"
        if stale and conf == "high":
            conf = "medium"

        if deduped:
            actionable = [f for f in deduped if f.severity in {"attention", "warning", "critical"}]
            if actionable:
                summary = f"{domain} health is {sev}: {actionable[0].title}"
            else:
                summary = f"{domain} health is {sev} ({len(deduped)} informational note(s))"
        else:
            summary = f"{domain} health is healthy"

        return DomainHealthAssessment(
            domain=domain,
            severity=sev,
            evaluated_at=now,
            confidence=conf,
            stale=stale,
            data_quality_notes=notes,
            findings=deduped,
            observation_count=len(all_obs),
            summary=summary,
        )
