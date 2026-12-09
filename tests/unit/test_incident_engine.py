"""Unit tests for M1-C3 IncidentEngine: hysteresis, deduplication, correlation, lifecycle."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fedora_intelligence.common.models_m1c3 import (
    ALL_DOMAINS,
    DomainHealthAssessment,
    DomainName,
    HealthFinding,
    HealthSeverity,
    SystemHealthAssessment,
)
from fedora_intelligence.daemon.intelligence import IncidentEngine

T0 = datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)


def _make_assessment(
    *,
    t: datetime,
    findings_by_domain: dict[DomainName, list[HealthFinding]] | None = None,
    unknown_domains: set[DomainName] | None = None,
    stale_domains: set[DomainName] | None = None,
) -> SystemHealthAssessment:
    fmap = findings_by_domain or {}
    unk = unknown_domains or set()
    stale = stale_domains or set()
    domains: dict[DomainName, DomainHealthAssessment] = {}
    for d in ALL_DOMAINS:
        flist = fmap.get(d, [])
        if d in unk:
            sev: HealthSeverity = "unknown"
        elif flist:
            sev = flist[0].severity
        else:
            sev = "healthy"
        domains[d] = DomainHealthAssessment(
            domain=d,
            severity=sev,
            evaluated_at=t,
            confidence="low" if d in unk else "high",
            stale=d in stale,
            findings=flist,
            observation_count=0 if d in unk else 1,
            summary=f"{d} {sev}",
        )
    return SystemHealthAssessment(
        evaluated_at=t,
        overall_severity="warning" if fmap else "healthy",
        confidence="high",
        domains=domains,
        summary="test",
    )


def _finding(
    *,
    rule_id: str = "hw.cpu_temp.warning",
    domain: DomainName = "hardware",
    severity: HealthSeverity = "warning",
    fingerprint: str = "fp_cpu_temp_0001",
    is_incident_candidate: bool = True,
    correlation_key: str | None = None,
    obs_id: str = "obs_0001",
) -> HealthFinding:
    return HealthFinding(
        rule_id=rule_id,
        domain=domain,
        severity=severity,
        is_incident_candidate=is_incident_candidate,
        title=f"Finding {rule_id}",
        explanation="Deterministic test explanation",
        fingerprint=fingerprint,
        correlation_key=correlation_key,
        observation_ids=[obs_id],
        confidence="high",
        provenance="test",
    )


def test_incident_open_hysteresis_dedup_ack_resolve_and_reopen() -> None:
    engine = IncidentEngine(open_threshold=2, resolve_threshold=2)

    # Tick 1 (warning): pending streak=1 -> does NOT open yet (prevents single-tick flapping)
    f1 = _finding(obs_id="obs_t1")
    changed1 = engine.process_assessment(_make_assessment(t=T0, findings_by_domain={"hardware": [f1]}))
    assert changed1 == []
    assert engine.active_incidents() == []

    # Tick 2 (warning): pending streak=2 -> opens active incident
    f2 = _finding(obs_id="obs_t2")
    changed2 = engine.process_assessment(
        _make_assessment(t=T0 + timedelta(seconds=15), findings_by_domain={"hardware": [f2]})
    )
    assert len(changed2) == 1
    inc = changed2[0]
    assert inc.status == "active"
    assert inc.occurrence_count == 1
    assert inc.fingerprint == "fp_cpu_temp_0001"
    orig_id = inc.incident_id

    # Tick 3 (escalated to critical, same fingerprint): deduplicated & severity updated
    f3 = _finding(severity="critical", obs_id="obs_t3")
    changed3 = engine.process_assessment(
        _make_assessment(t=T0 + timedelta(seconds=30), findings_by_domain={"hardware": [f3]})
    )
    assert len(changed3) == 1
    assert changed3[0].incident_id == orig_id
    assert changed3[0].severity == "critical"
    assert changed3[0].occurrence_count == 2
    assert "obs_t3" in changed3[0].observation_ids

    # Acknowledge incident
    acked = engine.acknowledge(orig_id)
    assert acked is not None and acked.status == "acknowledged"

    # Tick 4 (hardware domain unknown/stale): MUST NOT resolve active incident due to missing data!
    engine.process_assessment(_make_assessment(t=T0 + timedelta(seconds=45), unknown_domains={"hardware"}))
    assert engine.get_by_id(orig_id) is not None
    assert engine.get_by_id(orig_id).status == "acknowledged"  # type: ignore[union-attr]

    # Tick 5 (1st healthy observation): healthy_streak=1 -> still acknowledged (resolve hysteresis)
    engine.process_assessment(_make_assessment(t=T0 + timedelta(seconds=60)))
    assert engine.get_by_id(orig_id).status == "acknowledged"  # type: ignore[union-attr]
    assert engine.get_by_id(orig_id).healthy_streak == 1  # type: ignore[union-attr]

    # Tick 6 (2nd consecutive healthy observation): resolves!
    changed6 = engine.process_assessment(_make_assessment(t=T0 + timedelta(seconds=75)))
    assert len(changed6) == 1
    assert changed6[0].status == "resolved"
    assert changed6[0].resolved_at == T0 + timedelta(seconds=75)
    assert engine.active_incidents() == []

    # Tick 7 (recurs as critical): reopens immediately preserving incident_id and first_seen_at!
    f7 = _finding(severity="critical", obs_id="obs_t7")
    changed7 = engine.process_assessment(
        _make_assessment(t=T0 + timedelta(seconds=90), findings_by_domain={"hardware": [f7]})
    )
    assert len(changed7) == 1
    assert changed7[0].incident_id == orig_id
    assert changed7[0].status == "active"
    assert changed7[0].resolved_at is None
    assert changed7[0].first_seen_at == T0 + timedelta(seconds=15)
    assert changed7[0].occurrence_count == 3


def test_cross_collector_correlation_prevents_duplicate_incidents() -> None:
    engine = IncidentEngine(open_threshold=1, resolve_threshold=2)

    svc_finding = _finding(
        rule_id="services.system.unit_failed",
        domain="services",
        severity="warning",
        fingerprint="fp_svc_demo_0001",
        correlation_key="service:demo.service",
        obs_id="obs_svc_1",
    )
    net_finding = _finding(
        rule_id="network.listener.unidentified_wildcard",
        domain="network",
        severity="attention",
        fingerprint="fp_net_demo_0002",
        correlation_key="service:demo.service",
        obs_id="obs_net_1",
    )

    engine.process_assessment(
        _make_assessment(
            t=T0,
            findings_by_domain={"services": [svc_finding], "network": [net_finding]},
        )
    )
    active = engine.active_incidents()
    assert len(active) == 1
    assert active[0].rule_id == "services.system.unit_failed"
    assert set(active[0].observation_ids) == {"obs_svc_1", "obs_net_1"}


def test_informational_findings_never_create_incidents() -> None:
    engine = IncidentEngine(open_threshold=1, resolve_threshold=1)
    info_f = _finding(
        rule_id="network.listener.known_expected",
        domain="network",
        severity="info",
        is_incident_candidate=False,
        fingerprint="fp_hermes_9120",
    )
    hist_nvme = _finding(
        rule_id="storage.nvme.historical_errors",
        domain="storage",
        severity="attention",
        is_incident_candidate=False,
        fingerprint="fp_nvme_hist_001",
    )
    changed = engine.process_assessment(
        _make_assessment(
            t=T0,
            findings_by_domain={"network": [info_f], "storage": [hist_nvme]},
        )
    )
    assert changed == []
    assert engine.all_incidents() == []
