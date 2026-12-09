/**
 * Canonical M1-C4 TypeScript response contracts for the Fedora Intelligence desktop UI.
 * Mirrors the frozen backend Pydantic schemas verbatim — zero duplicate domain logic.
 */

export const ALL_DOMAINS = [
  'hardware',
  'power',
  'storage',
  'network',
  'security',
  'services',
] as const

export type DomainName = (typeof ALL_DOMAINS)[number]

export const ALL_SEVERITIES = [
  'healthy',
  'info',
  'attention',
  'warning',
  'critical',
  'unknown',
] as const

export type HealthSeverity = (typeof ALL_SEVERITIES)[number]

export const ALL_COLLECTOR_STATUSES = ['available', 'degraded', 'unavailable'] as const
export type CollectorStatus = (typeof ALL_COLLECTOR_STATUSES)[number]

export const ALL_FEATURE_AVAILABILITIES = [
  'available',
  'unsupported',
  'not_detected',
  'permission_limited',
  'dependency_missing',
  'temporarily_unavailable',
  'disabled_by_policy',
  'unknown',
] as const

export type FeatureAvailability = (typeof ALL_FEATURE_AVAILABILITIES)[number]
export type AvailabilityState = FeatureAvailability | CollectorStatus

export type ConfidenceLevel = 'high' | 'medium' | 'low'
export type IncidentStatus = 'active' | 'acknowledged' | 'resolved'

export type ApiErrorKind =
  | 'bad_request'
  | 'unauthorized'
  | 'not_found'
  | 'plugin_disabled'
  | 'upstream_error'
  | 'daemon_offline'
  | 'timeout_or_network'
  | 'malformed_response'
  | 'unknown_error'

export class ApiClientError extends Error {
  readonly kind: ApiErrorKind
  readonly statusCode: number | null
  readonly endpoint: string

  constructor(kind: ApiErrorKind, message: string, endpoint: string, statusCode: number | null = null) {
    super(message)
    this.name = 'ApiClientError'
    this.kind = kind
    this.statusCode = statusCode
    this.endpoint = endpoint
  }
}

export interface PingResponse {
  ok: boolean
  plugin: string
  version: string
  mode: string
  stage: string
  timestamp: string
  daemon: {
    online: boolean
    status?: string | null
    api_version?: string | null
    mode?: string | null
    stage?: string | null
    reason?: string | null
  }
}

export interface ObservationFreshness {
  collected_at: string | null
  last_success_at: string | null
  age_seconds: number | null
  stale: boolean
  stale_after_seconds: number
  interval_seconds: number
  consecutive_failures: number
  last_duration_ms: number | null
  last_error: string | null
}

export interface CollectorCapability {
  collector: string
  status: CollectorStatus
  reason: string | null
  missing_permissions: string[]
  available_features: string[]
  unavailable_features: string[]
  last_checked_at: string
}

export interface CapabilityFreshnessItem {
  collector: string
  capability: CollectorCapability
  freshness: ObservationFreshness | null
}

export interface CapabilitiesFreshnessResponse {
  api_version: string
  mode: string
  generated_at: string
  collectors: CapabilityFreshnessItem[]
}

export interface HealthFinding {
  rule_id: string
  domain: DomainName
  severity: HealthSeverity
  is_incident_candidate: boolean
  title: string
  explanation: string
  fingerprint: string
  correlation_key: string | null
  observation_ids: string[]
  confidence: ConfidenceLevel
  provenance: string
  evidence: Record<string, unknown>
}

export interface DomainHealthAssessment {
  domain: DomainName
  severity: HealthSeverity
  evaluated_at: string
  confidence: ConfidenceLevel
  stale: boolean
  data_quality_notes: string[]
  findings: HealthFinding[]
  observation_count: number
  summary: string
}

export interface SystemHealthAssessment {
  api_version: string
  mode: string
  evaluated_at: string
  overall_severity: HealthSeverity
  confidence: ConfidenceLevel
  psi_thresholds_enabled: boolean
  domains: Record<DomainName, DomainHealthAssessment>
  active_incident_count: number
  summary: string
}

export interface IncidentRecord {
  incident_id: string
  fingerprint: string
  rule_id: string
  domain: DomainName
  severity: HealthSeverity
  title: string
  explanation: string
  first_seen_at: string
  last_seen_at: string
  last_evaluated_at: string
  occurrence_count: number
  status: IncidentStatus
  observation_ids: string[]
  provenance: string
  confidence: ConfidenceLevel
  correlation_key: string | null
  resolved_at: string | null
  healthy_streak: number
}

export interface IncidentsResponse {
  api_version: string
  mode: string
  generated_at: string
  count: number
  items: IncidentRecord[]
}

export interface IncidentDetailResponse {
  api_version: string
  mode: string
  generated_at: string
  incident: IncidentRecord
}

export interface ActiveIncidentsFilter {
  domain?: DomainName
  severity?: HealthSeverity
  limit?: number
}

export interface IncidentHistoryFilter {
  domain?: DomainName
  status?: IncidentStatus
  severity?: HealthSeverity
  limit?: number
}

export interface ObservationsFilter {
  domain?: DomainName
  feature?: string
  limit?: number
}

export interface DaemonStatusResponse {
  api_version: string
  daemon_version: string
  stage: string
  mode: string
  status: 'healthy' | 'degraded' | 'starting'
  pid: number
  uid: number
  started_at: string
  uptime_seconds: number
  db_schema_version: number
  db_wal_mode: boolean
  dbus_registered: boolean
  socket_path: string
  buffered_metrics_count: number
  collectors_summary: Record<string, CollectorStatus>
}

export interface HostMetricsSnapshot {
  collected_at: string
  hostname: string | null
  os_pretty_name: string | null
  kernel_release: string | null
  uptime_seconds: number | null
  cpu_usage_percent: number | null
  load_avg_1m: number | null
  load_avg_5m: number | null
  load_avg_15m: number | null
  mem_total_bytes: number | null
  mem_available_bytes: number | null
  mem_used_percent: number | null
}

export interface SystemdProbeSnapshot {
  collected_at: string
  system_bus_reachable: boolean
  user_bus_reachable: boolean
  system_state: string | null
  failed_system_units_count: number | null
  failed_user_units_count: number | null
  hermes_gateway_active_state: string | null
  hermes_gateway_sub_state: string | null
}

export interface JournalProbeSnapshot {
  collected_at: string
  journal_scope: 'user_only' | 'auto'
  system_journal_policy_disabled: boolean
  data_threshold_bytes: number | null
  cached: boolean
  sd_journal_available: boolean
  system_journal_readable: boolean
  user_journal_readable: boolean
  system_entries_sampled: number
  user_entries_sampled: number
  effective_uid: number
  effective_groups: string[]
  boot_id: string | null
}

export interface JournalProbeResponse {
  api_version: string
  mode: string
  generated_at: string
  probe: JournalProbeSnapshot | null
  capability: CollectorCapability
}

export interface NormalizedObservation {
  observation_id: string
  domain: DomainName
  feature: string
  observation_type: string
  value: unknown
  unit: string | null
  collected_at: string
  source_timestamp: string | null
  source_collector: string
  availability: FeatureAvailability
  availability_reason: string | null
  freshness: ObservationFreshness
  confidence: ConfidenceLevel
  provenance: string
  fingerprint: string
  correlation_key: string | null
}

export interface ObservationsResponse {
  api_version: string
  mode: string
  generated_at: string
  count: number
  items: NormalizedObservation[]
}

export interface ObservationDetailResponse {
  api_version: string
  mode: string
  generated_at: string
  observation: NormalizedObservation
}

export interface DomainHealthResponse {
  api_version: string
  mode: string
  generated_at: string
  assessment: DomainHealthAssessment
}

export interface OverviewResponse {
  api_version: string
  mode: string
  generated_at: string
  daemon: DaemonStatusResponse
  host_metrics: HostMetricsSnapshot | null
  systemd_probe: SystemdProbeSnapshot | null
  journal_probe: JournalProbeSnapshot | null
  capabilities: CollectorCapability[]
}
