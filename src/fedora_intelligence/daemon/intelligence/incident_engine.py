"""Deterministic incident lifecycle, hysteresis, deduplication, and correlation engine (M1-C3).

Design guarantees:
- Only findings with `is_incident_candidate=True` can open or update incidents.
- Open hysteresis (`open_threshold` default 2 for non-critical, 1 for critical) prevents
  single-tick jitter from creating flapping incidents.
- Resolve hysteresis (`resolve_threshold` default 2) requires consecutive healthy evaluations
  of an available (non-unknown, non-stale) domain before resolving an incident.
- Cross-collector correlation merges findings sharing `correlation_key` into the existing
  active incident's `observation_ids` instead of opening duplicate incidents.
- Supports `active`, `acknowledged`, and `resolved` states plus deterministic reopening.
- Strictly read-only / advisory: ZERO automatic remediation or system actions.
"""

from __future__ import annotations

import hashlib
from datetime import datetime

from fedora_intelligence.common.models import utc_now
from fedora_intelligence.common.models_m1c3 import (
    SEVERITY_RANK,
    DomainName,
    HealthFinding,
    IncidentRecord,
    SystemHealthAssessment,
)


def _make_incident_id(fingerprint: str) -> str:
    digest = hashlib.sha256(f"inc|{fingerprint}".encode()).hexdigest()[:14]
    return f"inc_{digest}"


class IncidentEngine:
    """Manages deterministic incident lifecycles from HealthEngine assessments."""

    def __init__(
        self,
        *,
        open_threshold: int = 2,
        resolve_threshold: int = 2,
        initial_incidents: list[IncidentRecord] | None = None,
    ) -> None:
        if open_threshold < 1 or resolve_threshold < 1:
            raise ValueError("Hysteresis thresholds must be >= 1")
        self._open_threshold = open_threshold
        self._resolve_threshold = resolve_threshold
        self._incidents: dict[str, IncidentRecord] = {}
        self._pending_streaks: dict[str, int] = {}

        if initial_incidents:
            for inc in initial_incidents:
                self._incidents[inc.fingerprint] = inc

    @property
    def open_threshold(self) -> int:
        return self._open_threshold

    @property
    def resolve_threshold(self) -> int:
        return self._resolve_threshold

    def load_incidents(self, incidents: list[IncidentRecord]) -> None:
        """Hydrate incident state from persistent SQLite storage on daemon startup."""
        self._incidents.clear()
        for inc in incidents:
            self._incidents[inc.fingerprint] = inc

    def all_incidents(self) -> list[IncidentRecord]:
        return sorted(
            self._incidents.values(),
            key=lambda i: (0 if i.status != "resolved" else 1, -SEVERITY_RANK[i.severity], i.incident_id),
        )

    def active_incidents(self) -> list[IncidentRecord]:
        return [i for i in self.all_incidents() if i.status in {"active", "acknowledged"}]

    def get_by_id(self, incident_id: str) -> IncidentRecord | None:
        for inc in self._incidents.values():
            if inc.incident_id == incident_id:
                return inc
        return None

    def acknowledge(self, incident_id: str) -> IncidentRecord | None:
        """Transition an active incident to acknowledged (domain method; no HTTP mutation route)."""
        inc = self.get_by_id(incident_id)
        if inc is None or inc.status != "active":
            return inc
        updated = inc.model_copy(update={"status": "acknowledged"})
        self._incidents[inc.fingerprint] = updated
        return updated

    def process_assessment(
        self,
        assessment: SystemHealthAssessment,
        *,
        evaluated_at: datetime | None = None,
    ) -> list[IncidentRecord]:
        """Apply one SystemHealthAssessment and return the list of created/mutated incidents."""
        now = evaluated_at or assessment.evaluated_at or utc_now()
        changed: dict[str, IncidentRecord] = {}

        # 1. Collect all incident-candidate findings across domains.
        candidates: list[HealthFinding] = []
        for dom_assess in assessment.domains.values():
            for finding in dom_assess.findings:
                if finding.is_incident_candidate and finding.severity in {
                    "attention",
                    "warning",
                    "critical",
                }:
                    candidates.append(finding)

        # Prioritize higher-severity findings first so correlation attaches secondary findings cleanly.
        candidates.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.domain, f.rule_id, f.fingerprint))

        seen_fingerprints: set[str] = set()
        seen_correlation_keys: dict[str, str] = {}

        # Pre-seed active/acknowledged correlation index so new correlated symptoms merge into them.
        for fp, inc in self._incidents.items():
            if inc.status in {"active", "acknowledged"} and inc.correlation_key:
                seen_correlation_keys[inc.correlation_key] = fp

        for finding in candidates:
            # Check cross-collector correlation first: if an active incident already owns this
            # correlation_key under a different fingerprint, merge observations instead of duplicating!
            if (
                finding.correlation_key
                and finding.correlation_key in seen_correlation_keys
                and seen_correlation_keys[finding.correlation_key] != finding.fingerprint
            ):
                primary_fp = seen_correlation_keys[finding.correlation_key]
                primary = self._incidents[primary_fp]
                merged_obs = list(dict.fromkeys([*primary.observation_ids, *finding.observation_ids]))[-32:]
                new_sev = (
                    finding.severity
                    if SEVERITY_RANK[finding.severity] > SEVERITY_RANK[primary.severity]
                    else primary.severity
                )
                updated = primary.model_copy(
                    update={
                        "severity": new_sev,
                        "last_seen_at": now,
                        "last_evaluated_at": now,
                        "observation_ids": merged_obs,
                        "healthy_streak": 0,
                    }
                )
                self._incidents[primary_fp] = updated
                changed[primary_fp] = updated
                seen_fingerprints.add(primary_fp)
                continue

            fp = finding.fingerprint
            seen_fingerprints.add(fp)
            existing = self._incidents.get(fp)

            if existing is not None and existing.status in {"active", "acknowledged"}:
                merged_obs = list(dict.fromkeys([*existing.observation_ids, *finding.observation_ids]))[-32:]
                updated = existing.model_copy(
                    update={
                        "severity": finding.severity,
                        "title": finding.title,
                        "explanation": finding.explanation,
                        "last_seen_at": now,
                        "last_evaluated_at": now,
                        "occurrence_count": existing.occurrence_count + 1,
                        "observation_ids": merged_obs,
                        "confidence": finding.confidence,
                        "healthy_streak": 0,
                    }
                )
                self._incidents[fp] = updated
                changed[fp] = updated
                if updated.correlation_key:
                    seen_correlation_keys[updated.correlation_key] = fp
                continue

            # Open hysteresis: critical opens on tick 1; warning/attention require open_threshold.
            required = 1 if finding.severity == "critical" else self._open_threshold
            streak = self._pending_streaks.get(fp, 0) + 1
            self._pending_streaks[fp] = streak
            if streak < required:
                continue

            self._pending_streaks.pop(fp, None)
            if existing is not None and existing.status == "resolved":
                # Deterministic reopening of a recurring fingerprint
                merged_obs = list(dict.fromkeys([*existing.observation_ids, *finding.observation_ids]))[-32:]
                reopened = existing.model_copy(
                    update={
                        "status": "active",
                        "severity": finding.severity,
                        "title": finding.title,
                        "explanation": finding.explanation,
                        "last_seen_at": now,
                        "last_evaluated_at": now,
                        "resolved_at": None,
                        "occurrence_count": existing.occurrence_count + 1,
                        "observation_ids": merged_obs,
                        "confidence": finding.confidence,
                        "healthy_streak": 0,
                    }
                )
                self._incidents[fp] = reopened
                changed[fp] = reopened
                if reopened.correlation_key:
                    seen_correlation_keys[reopened.correlation_key] = fp
            else:
                created = IncidentRecord(
                    incident_id=_make_incident_id(fp),
                    fingerprint=fp,
                    rule_id=finding.rule_id,
                    domain=finding.domain,
                    severity=finding.severity,
                    title=finding.title,
                    explanation=finding.explanation,
                    first_seen_at=now,
                    last_seen_at=now,
                    last_evaluated_at=now,
                    occurrence_count=1,
                    status="active",
                    observation_ids=list(finding.observation_ids),
                    provenance=finding.provenance,
                    confidence=finding.confidence,
                    correlation_key=finding.correlation_key,
                    resolved_at=None,
                    healthy_streak=0,
                )
                self._incidents[fp] = created
                changed[fp] = created
                if created.correlation_key:
                    seen_correlation_keys[created.correlation_key] = fp

        # 2. Clear pending streaks for conditions no longer observed.
        for pending_fp in list(self._pending_streaks.keys()):
            if pending_fp not in seen_fingerprints:
                self._pending_streaks.pop(pending_fp, None)

        # 3. Resolution hysteresis for active/acknowledged incidents no longer firing.
        evaluated_domains: set[DomainName] = {
            d for d, da in assessment.domains.items() if da.severity != "unknown" and not da.stale
        }
        for fp, inc in list(self._incidents.items()):
            if inc.status not in {"active", "acknowledged"}:
                continue
            if fp in seen_fingerprints:
                continue
            if inc.domain not in evaluated_domains:
                # Never resolve an incident simply because telemetry went missing or stale!
                continue
            new_streak = inc.healthy_streak + 1
            if new_streak >= self._resolve_threshold:
                resolved = inc.model_copy(
                    update={
                        "status": "resolved",
                        "resolved_at": now,
                        "last_evaluated_at": now,
                        "healthy_streak": new_streak,
                    }
                )
                self._incidents[fp] = resolved
                changed[fp] = resolved
            else:
                progressed = inc.model_copy(
                    update={
                        "last_evaluated_at": now,
                        "healthy_streak": new_streak,
                    }
                )
                self._incidents[fp] = progressed
                changed[fp] = progressed

        return list(changed.values())
