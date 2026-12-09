"""M1-C3 domain models: normalized observations, deterministic health assessments, incidents, APIs.

Strictly additive module preserving all M1-B (`models.py`), M1-C1 (`models_m1c.py`),
and M1-C2 (`models_m1c2.py`) models and serialized JSON representations unchanged.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field

from fedora_intelligence.common.models import (
    API_VERSION,
    AUTONOMY_MODE,
    CollectorCapability,
    StrictModel,
    utc_now,
)
from fedora_intelligence.common.models_m1c import FeatureAvailability, ObservationFreshness

DomainName = Literal[
    "hardware",
    "power",
    "storage",
    "network",
    "security",
    "services",
]

ALL_DOMAINS: tuple[DomainName, ...] = (
    "hardware",
    "power",
    "storage",
    "network",
    "security",
    "services",
)

HealthSeverity = Literal[
    "healthy",
    "info",
    "attention",
    "warning",
    "critical",
    "unknown",
]

SEVERITY_RANK: dict[HealthSeverity, int] = {
    "healthy": 0,
    "info": 1,
    "attention": 2,
    "warning": 3,
    "critical": 4,
    "unknown": -1,
}

ConfidenceLevel = Literal["high", "medium", "low"]

IncidentStatus = Literal["active", "acknowledged", "resolved"]


# ---------------------------------------------------------------------------
# Unified Normalized Observation Model
# ---------------------------------------------------------------------------


class NormalizedObservation(StrictModel):
    """Canonical normalized observation across all six Fedora Intelligence domains."""

    observation_id: str = Field(min_length=4, max_length=96)
    domain: DomainName
    feature: str = Field(min_length=1, max_length=128)
    observation_type: str = Field(min_length=1, max_length=64)
    value: Any | None = None
    unit: str | None = Field(default=None, max_length=32)
    collected_at: datetime = Field(default_factory=utc_now)
    source_timestamp: datetime | None = None
    source_collector: str = Field(min_length=1, max_length=64)
    availability: FeatureAvailability
    availability_reason: str | None = Field(default=None, max_length=256)
    freshness: ObservationFreshness
    confidence: ConfidenceLevel = "high"
    provenance: str = Field(min_length=1, max_length=256)
    fingerprint: str = Field(min_length=8, max_length=64)
    correlation_key: str | None = Field(default=None, max_length=128)


# ---------------------------------------------------------------------------
# Deterministic Health Engine Models
# ---------------------------------------------------------------------------


class HealthFinding(StrictModel):
    """Single explainable deterministic rule evaluation result."""

    rule_id: str = Field(min_length=3, max_length=96)
    domain: DomainName
    severity: HealthSeverity
    is_incident_candidate: bool = False
    title: str = Field(min_length=1, max_length=160)
    explanation: str = Field(min_length=1, max_length=512)
    fingerprint: str = Field(min_length=8, max_length=64)
    correlation_key: str | None = Field(default=None, max_length=128)
    observation_ids: list[str] = Field(default_factory=list)
    confidence: ConfidenceLevel = "high"
    provenance: str = Field(min_length=1, max_length=256)
    evidence: dict[str, Any] = Field(default_factory=dict)


class DomainHealthAssessment(StrictModel):
    """Deterministic health assessment for a single intelligence domain."""

    domain: DomainName
    severity: HealthSeverity
    evaluated_at: datetime = Field(default_factory=utc_now)
    confidence: ConfidenceLevel
    stale: bool = False
    data_quality_notes: list[str] = Field(default_factory=list)
    findings: list[HealthFinding] = Field(default_factory=list)
    observation_count: int = Field(default=0, ge=0)
    summary: str = Field(min_length=1, max_length=256)


class SystemHealthAssessment(StrictModel):
    """Unified deterministic system health assessment across all six domains."""

    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    evaluated_at: datetime = Field(default_factory=utc_now)
    overall_severity: HealthSeverity
    confidence: ConfidenceLevel
    psi_thresholds_enabled: bool = False
    domains: dict[DomainName, DomainHealthAssessment]
    active_incident_count: int = Field(default=0, ge=0)
    summary: str = Field(min_length=1, max_length=256)


# ---------------------------------------------------------------------------
# Incident Lifecycle Models
# ---------------------------------------------------------------------------


class IncidentRecord(StrictModel):
    """Tracked incident with fingerprint deduplication, hysteresis, and provenance."""

    incident_id: str = Field(min_length=4, max_length=96)
    fingerprint: str = Field(min_length=8, max_length=64)
    rule_id: str = Field(min_length=3, max_length=96)
    domain: DomainName
    severity: HealthSeverity
    title: str = Field(min_length=1, max_length=160)
    explanation: str = Field(min_length=1, max_length=512)
    first_seen_at: datetime
    last_seen_at: datetime
    last_evaluated_at: datetime
    occurrence_count: int = Field(default=1, ge=1)
    status: IncidentStatus = "active"
    observation_ids: list[str] = Field(default_factory=list)
    provenance: str = Field(min_length=1, max_length=256)
    confidence: ConfidenceLevel = "high"
    correlation_key: str | None = Field(default=None, max_length=128)
    resolved_at: datetime | None = None
    healthy_streak: int = Field(default=0, ge=0)


# ---------------------------------------------------------------------------
# Bounded Read-Only Query & Response Contracts (M1-C3)
# ---------------------------------------------------------------------------


class ObservationsQuery(StrictModel):
    """Validated query parameters for GET /v1/observations."""

    domain: DomainName | None = None
    feature: str | None = Field(default=None, min_length=1, max_length=128)
    limit: int = Field(default=100, ge=1, le=500)


class IncidentsQuery(StrictModel):
    """Validated query parameters for GET /v1/incidents and /v1/incidents/history."""

    domain: DomainName | None = None
    status: IncidentStatus | None = None
    severity: HealthSeverity | None = None
    limit: int = Field(default=50, ge=1, le=200)


class DomainHealthResponse(StrictModel):
    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    assessment: DomainHealthAssessment


class ObservationsResponse(StrictModel):
    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    count: int = Field(ge=0)
    items: list[NormalizedObservation]


class ObservationDetailResponse(StrictModel):
    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    observation: NormalizedObservation


class IncidentsResponse(StrictModel):
    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    count: int = Field(ge=0)
    items: list[IncidentRecord]


class IncidentDetailResponse(StrictModel):
    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    incident: IncidentRecord


class CapabilityFreshnessItem(StrictModel):
    """Combined collector capability and observation freshness report."""

    collector: str
    capability: CollectorCapability
    freshness: ObservationFreshness | None = None


class CapabilitiesFreshnessResponse(StrictModel):
    api_version: Literal["v1"] = API_VERSION
    mode: Literal["read_only"] = AUTONOMY_MODE
    generated_at: datetime = Field(default_factory=utc_now)
    collectors: list[CapabilityFreshnessItem]
