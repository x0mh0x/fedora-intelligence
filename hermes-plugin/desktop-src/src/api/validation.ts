/**
 * Defensive runtime validation & HTTP/REST error classification for M1-C4 API payloads.
 * Rejects malformed responses cleanly instead of throwing uncaught renderer TypeErrors.
 */

import {
  ALL_COLLECTOR_STATUSES,
  ALL_DOMAINS,
  ALL_FEATURE_AVAILABILITIES,
  ALL_SEVERITIES,
  ApiClientError,
  type ApiErrorKind,
  type CapabilitiesFreshnessResponse,
  type CapabilityFreshnessItem,
  type CollectorCapability,
  type CollectorStatus,
  type ConfidenceLevel,
  type DaemonStatusResponse,
  type DomainHealthAssessment,
  type DomainHealthResponse,
  type DomainName,
  type FeatureAvailability,
  type HealthFinding,
  type HealthSeverity,
  type HostMetricsSnapshot,
  type IncidentDetailResponse,
  type IncidentRecord,
  type IncidentStatus,
  type IncidentsResponse,
  type JournalProbeResponse,
  type JournalProbeSnapshot,
  type NormalizedObservation,
  type ObservationDetailResponse,
  type ObservationFreshness,
  type ObservationsResponse,
  type OverviewResponse,
  type PingResponse,
  type SystemHealthAssessment,
  type SystemdProbeSnapshot,
} from './types'

const DOMAIN_SET = new Set<string>(ALL_DOMAINS)
const SEVERITY_SET = new Set<string>(ALL_SEVERITIES)
const COLLECTOR_STATUS_SET = new Set<string>(ALL_COLLECTOR_STATUSES)
const FEATURE_AVAILABILITY_SET = new Set<string>(ALL_FEATURE_AVAILABILITIES)
const CONFIDENCE_SET = new Set<string>(['high', 'medium', 'low'])
const INCIDENT_STATUS_SET = new Set<string>(['active', 'acknowledged', 'resolved'])

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function asString(v: unknown): string | null {
  return typeof v === 'string' ? v : null
}

function asNumber(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null
}

function asBool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null
}

function asStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return []
  return v.filter((item): item is string => typeof item === 'string')
}

function requireRecord(v: unknown, endpoint: string, label: string): Record<string, unknown> {
  if (!isRecord(v)) {
    throw new ApiClientError('malformed_response', `Expected object for ${label}`, endpoint)
  }
  return v
}

function requireString(obj: Record<string, unknown>, key: string, endpoint: string): string {
  const val = asString(obj[key])
  if (val === null) {
    throw new ApiClientError('malformed_response', `Missing or invalid string field '${key}'`, endpoint)
  }
  return val
}

function requireNumber(obj: Record<string, unknown>, key: string, endpoint: string): number {
  const val = asNumber(obj[key])
  if (val === null) {
    throw new ApiClientError('malformed_response', `Missing or invalid numeric field '${key}'`, endpoint)
  }
  return val
}

function requireBool(obj: Record<string, unknown>, key: string, endpoint: string): boolean {
  const val = asBool(obj[key])
  if (val === null) {
    throw new ApiClientError('malformed_response', `Missing or invalid boolean field '${key}'`, endpoint)
  }
  return val
}

function parseSeverity(v: unknown, endpoint: string): HealthSeverity {
  if (typeof v === 'string' && SEVERITY_SET.has(v)) {
    return v as HealthSeverity
  }
  throw new ApiClientError('malformed_response', `Invalid health severity: ${String(v)}`, endpoint)
}

function parseDomain(v: unknown, endpoint: string): DomainName {
  if (typeof v === 'string' && DOMAIN_SET.has(v)) {
    return v as DomainName
  }
  throw new ApiClientError('malformed_response', `Invalid domain name: ${String(v)}`, endpoint)
}

function parseConfidence(v: unknown): ConfidenceLevel {
  return typeof v === 'string' && CONFIDENCE_SET.has(v) ? (v as ConfidenceLevel) : 'low'
}

function parseCollectorStatus(v: unknown, endpoint: string): CollectorStatus {
  if (typeof v === 'string' && COLLECTOR_STATUS_SET.has(v)) {
    return v as CollectorStatus
  }
  throw new ApiClientError('malformed_response', `Invalid collector status: ${String(v)}`, endpoint)
}

function parseFeatureAvailability(v: unknown, endpoint: string): FeatureAvailability {
  if (typeof v === 'string' && FEATURE_AVAILABILITY_SET.has(v)) {
    return v as FeatureAvailability
  }
  throw new ApiClientError('malformed_response', `Invalid feature availability: ${String(v)}`, endpoint)
}

function parseSystemdProbe(raw: unknown, endpoint: string): SystemdProbeSnapshot | null {
  if (!isRecord(raw)) return null
  return {
    collected_at: asString(raw.collected_at) ?? '',
    system_bus_reachable: asBool(raw.system_bus_reachable) ?? false,
    user_bus_reachable: asBool(raw.user_bus_reachable) ?? false,
    system_state: asString(raw.system_state),
    failed_system_units_count: asNumber(raw.failed_system_units_count),
    failed_user_units_count: asNumber(raw.failed_user_units_count),
    hermes_gateway_active_state: asString(raw.hermes_gateway_active_state),
    hermes_gateway_sub_state: asString(raw.hermes_gateway_sub_state),
  }
}

function parseJournalProbe(raw: unknown, endpoint: string): JournalProbeSnapshot | null {
  if (!isRecord(raw)) return null
  const scopeRaw = asString(raw.journal_scope)
  const journal_scope: 'user_only' | 'auto' = scopeRaw === 'auto' ? 'auto' : 'user_only'
  return {
    collected_at: asString(raw.collected_at) ?? '',
    journal_scope,
    system_journal_policy_disabled: asBool(raw.system_journal_policy_disabled) ?? true,
    data_threshold_bytes: asNumber(raw.data_threshold_bytes),
    cached: asBool(raw.cached) ?? false,
    sd_journal_available: asBool(raw.sd_journal_available) ?? false,
    system_journal_readable: asBool(raw.system_journal_readable) ?? false,
    user_journal_readable: asBool(raw.user_journal_readable) ?? false,
    system_entries_sampled: asNumber(raw.system_entries_sampled) ?? 0,
    user_entries_sampled: asNumber(raw.user_entries_sampled) ?? 0,
    effective_uid: asNumber(raw.effective_uid) ?? 0,
    effective_groups: asStringArray(raw.effective_groups),
    boot_id: asString(raw.boot_id),
  }
}

function parseCollectorCapability(raw: unknown, endpoint: string): CollectorCapability {
  const obj = requireRecord(raw, endpoint, 'CollectorCapability')
  return {
    collector: requireString(obj, 'collector', endpoint),
    status: parseCollectorStatus(obj.status, endpoint),
    reason: asString(obj.reason),
    missing_permissions: asStringArray(obj.missing_permissions),
    available_features: asStringArray(obj.available_features),
    unavailable_features: asStringArray(obj.unavailable_features),
    last_checked_at: requireString(obj, 'last_checked_at', endpoint),
  }
}

function parseFreshness(raw: unknown, endpoint: string): ObservationFreshness | null {
  if (raw === null || raw === undefined) return null
  const obj = requireRecord(raw, endpoint, 'ObservationFreshness')
  return {
    collected_at: asString(obj.collected_at),
    last_success_at: asString(obj.last_success_at),
    age_seconds: asNumber(obj.age_seconds),
    stale: requireBool(obj, 'stale', endpoint),
    stale_after_seconds: requireNumber(obj, 'stale_after_seconds', endpoint),
    interval_seconds: requireNumber(obj, 'interval_seconds', endpoint),
    consecutive_failures: asNumber(obj.consecutive_failures) ?? 0,
    last_duration_ms: asNumber(obj.last_duration_ms),
    last_error: asString(obj.last_error),
  }
}

function parseHealthFinding(raw: unknown, endpoint: string): HealthFinding {
  const obj = requireRecord(raw, endpoint, 'HealthFinding')
  return {
    rule_id: requireString(obj, 'rule_id', endpoint),
    domain: parseDomain(obj.domain, endpoint),
    severity: parseSeverity(obj.severity, endpoint),
    is_incident_candidate: asBool(obj.is_incident_candidate) ?? false,
    title: requireString(obj, 'title', endpoint),
    explanation: requireString(obj, 'explanation', endpoint),
    fingerprint: requireString(obj, 'fingerprint', endpoint),
    correlation_key: asString(obj.correlation_key),
    observation_ids: asStringArray(obj.observation_ids),
    confidence: parseConfidence(obj.confidence),
    provenance: asString(obj.provenance) ?? 'fi-daemon',
    evidence: isRecord(obj.evidence) ? obj.evidence : {},
  }
}

function parseDomainAssessment(raw: unknown, endpoint: string): DomainHealthAssessment {
  const obj = requireRecord(raw, endpoint, 'DomainHealthAssessment')
  const rawFindings = Array.isArray(obj.findings) ? obj.findings : []
  return {
    domain: parseDomain(obj.domain, endpoint),
    severity: parseSeverity(obj.severity, endpoint),
    evaluated_at: requireString(obj, 'evaluated_at', endpoint),
    confidence: parseConfidence(obj.confidence),
    stale: asBool(obj.stale) ?? false,
    data_quality_notes: asStringArray(obj.data_quality_notes),
    findings: rawFindings.map((f) => parseHealthFinding(f, endpoint)),
    observation_count: asNumber(obj.observation_count) ?? 0,
    summary: requireString(obj, 'summary', endpoint),
  }
}

function isDetailResourceEndpoint(endpoint: string): boolean {
  return (
    (endpoint.startsWith('/daemon/incidents/') && endpoint !== '/daemon/incidents/history') ||
    endpoint.startsWith('/daemon/observations/')
  )
}

export function classifyRestError(err: unknown, endpoint: string): ApiClientError {
  if (err instanceof ApiClientError) {
    return err
  }

  // Inspect structured daemon error payloads if a host wrapper returned an error object
  if (isRecord(err)) {
    const code = asString(err.error_code)
    const msg = asString(err.message) ?? 'Request failed'
    const status = asNumber(err.status) ?? asNumber(err.statusCode)
    if (code === 'daemon_offline' || code === 'daemon_unreachable' || err.daemon_online === false) {
      return new ApiClientError('daemon_offline', msg, endpoint, status ?? 503)
    }
    if (code === 'not_found') {
      return new ApiClientError('not_found', msg, endpoint, status ?? 404)
    }
    if (status !== null) {
      return errorFromHttpStatus(status, msg, endpoint)
    }
  }

  const text = err instanceof Error ? err.message : String(err ?? 'Unknown error')
  const lower = text.toLowerCase()

  if (lower.includes('daemon_offline') || lower.includes('daemon_unreachable') || lower.includes('503')) {
    return new ApiClientError('daemon_offline', text, endpoint, 503)
  }
  if (lower.includes('502') || lower.includes('bad gateway') || lower.includes('invalid_daemon_response')) {
    return new ApiClientError('upstream_error', text, endpoint, 502)
  }
  if (lower.includes('401') || lower.includes('unauthorized')) {
    return new ApiClientError('unauthorized', text, endpoint, 401)
  }
  if (lower.includes('404') || lower.includes('not found')) {
    const kind: ApiErrorKind = isDetailResourceEndpoint(endpoint) ? 'not_found' : 'plugin_disabled'
    return new ApiClientError(kind, text, endpoint, 404)
  }
  if (lower.includes('400') || lower.includes('bad request') || lower.includes('validation_error')) {
    return new ApiClientError('bad_request', text, endpoint, 400)
  }
  if (
    lower.includes('timeout') ||
    lower.includes('timed out') ||
    lower.includes('network') ||
    lower.includes('econnrefused') ||
    lower.includes('failed to fetch')
  ) {
    return new ApiClientError('timeout_or_network', text, endpoint, null)
  }
  if (lower.includes('json') || lower.includes('unexpected token')) {
    return new ApiClientError('malformed_response', text, endpoint, null)
  }

  return new ApiClientError('unknown_error', text, endpoint, null)
}

function errorFromHttpStatus(status: number, message: string, endpoint: string): ApiClientError {
  if (status === 404) {
    const kind: ApiErrorKind = isDetailResourceEndpoint(endpoint) ? 'not_found' : 'plugin_disabled'
    return new ApiClientError(kind, message, endpoint, 404)
  }
  const kindMap: Record<number, ApiErrorKind> = {
    400: 'bad_request',
    401: 'unauthorized',
    502: 'upstream_error',
    503: 'daemon_offline',
  }
  return new ApiClientError(kindMap[status] ?? 'unknown_error', message, endpoint, status)
}

function rejectDaemonErrorEnvelope(obj: Record<string, unknown>, endpoint: string): void {
  if (obj.daemon_online === false) {
    const code = asString(obj.error_code)
    const msg = asString(obj.message) ?? 'Fedora Intelligence daemon is offline'
    const kind: ApiErrorKind = code === 'invalid_daemon_response' ? 'upstream_error' : 'daemon_offline'
    throw new ApiClientError(kind, msg, endpoint, kind === 'upstream_error' ? 502 : 503)
  }
  if (typeof obj.error_code === 'string' && !('api_version' in obj && 'domains' in obj)) {
    const msg = asString(obj.message) ?? obj.error_code
    if (obj.error_code === 'not_found') {
      throw new ApiClientError('not_found', msg, endpoint, 404)
    }
    throw new ApiClientError('bad_request', msg, endpoint, 400)
  }
}

export function parsePingResponse(raw: unknown, endpoint = '/ping'): PingResponse {
  const obj = requireRecord(raw, endpoint, 'PingResponse')
  const daemonRaw = isRecord(obj.daemon) ? obj.daemon : {}
  return {
    ok: requireBool(obj, 'ok', endpoint),
    plugin: requireString(obj, 'plugin', endpoint),
    version: requireString(obj, 'version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    stage: asString(obj.stage) ?? 'M1-A',
    timestamp: requireString(obj, 'timestamp', endpoint),
    daemon: {
      online: asBool(daemonRaw.online) ?? false,
      status: asString(daemonRaw.status),
      api_version: asString(daemonRaw.api_version),
      mode: asString(daemonRaw.mode),
      stage: asString(daemonRaw.stage),
      reason: asString(daemonRaw.reason),
    },
  }
}

export function parseSystemHealthAssessment(
  raw: unknown,
  endpoint = '/daemon/health/system'
): SystemHealthAssessment {
  const obj = requireRecord(raw, endpoint, 'SystemHealthAssessment')
  rejectDaemonErrorEnvelope(obj, endpoint)
  const rawDomains = requireRecord(obj.domains, endpoint, 'SystemHealthAssessment.domains')

  const domains = {} as Record<DomainName, DomainHealthAssessment>
  for (const domain of ALL_DOMAINS) {
    const entry = rawDomains[domain]
    if (entry === undefined) {
      throw new ApiClientError('malformed_response', `Missing domain '${domain}' in system health`, endpoint)
    }
    domains[domain] = parseDomainAssessment(entry, endpoint)
  }

  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    evaluated_at: requireString(obj, 'evaluated_at', endpoint),
    overall_severity: parseSeverity(obj.overall_severity, endpoint),
    confidence: parseConfidence(obj.confidence),
    psi_thresholds_enabled: asBool(obj.psi_thresholds_enabled) ?? false,
    domains,
    active_incident_count: asNumber(obj.active_incident_count) ?? 0,
    summary: requireString(obj, 'summary', endpoint),
  }
}

export function parseOverviewResponse(raw: unknown, endpoint = '/daemon/overview'): OverviewResponse {
  const obj = requireRecord(raw, endpoint, 'OverviewResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)

  const daemonObj = requireRecord(obj.daemon, endpoint, 'OverviewResponse.daemon')
  const rawCollectors = isRecord(daemonObj.collectors_summary) ? daemonObj.collectors_summary : {}
  const collectorsSummary: Record<string, CollectorStatus> = {}
  for (const [k, v] of Object.entries(rawCollectors)) {
    if (typeof v === 'string' && COLLECTOR_STATUS_SET.has(v)) {
      collectorsSummary[k] = v as CollectorStatus
    }
  }

  const rawStatus = asString(daemonObj.status)
  const daemonStatus: DaemonStatusResponse['status'] =
    rawStatus === 'healthy' || rawStatus === 'degraded' || rawStatus === 'starting'
      ? rawStatus
      : 'degraded'

  const daemon: DaemonStatusResponse = {
    api_version: requireString(daemonObj, 'api_version', endpoint),
    daemon_version: requireString(daemonObj, 'daemon_version', endpoint),
    stage: asString(daemonObj.stage) ?? 'M1-B',
    mode: requireString(daemonObj, 'mode', endpoint),
    status: daemonStatus,
    pid: requireNumber(daemonObj, 'pid', endpoint),
    uid: requireNumber(daemonObj, 'uid', endpoint),
    started_at: requireString(daemonObj, 'started_at', endpoint),
    uptime_seconds: requireNumber(daemonObj, 'uptime_seconds', endpoint),
    db_schema_version: requireNumber(daemonObj, 'db_schema_version', endpoint),
    db_wal_mode: requireBool(daemonObj, 'db_wal_mode', endpoint),
    dbus_registered: requireBool(daemonObj, 'dbus_registered', endpoint),
    socket_path: asString(daemonObj.socket_path) ?? '',
    buffered_metrics_count: asNumber(daemonObj.buffered_metrics_count) ?? 0,
    collectors_summary: collectorsSummary,
  }

  let hostMetrics: HostMetricsSnapshot | null = null
  if (isRecord(obj.host_metrics)) {
    const hm = obj.host_metrics
    hostMetrics = {
      collected_at: asString(hm.collected_at) ?? requireString(obj, 'generated_at', endpoint),
      hostname: asString(hm.hostname),
      os_pretty_name: asString(hm.os_pretty_name),
      kernel_release: asString(hm.kernel_release),
      uptime_seconds: asNumber(hm.uptime_seconds),
      cpu_usage_percent: asNumber(hm.cpu_usage_percent),
      load_avg_1m: asNumber(hm.load_avg_1m),
      load_avg_5m: asNumber(hm.load_avg_5m),
      load_avg_15m: asNumber(hm.load_avg_15m),
      mem_total_bytes: asNumber(hm.mem_total_bytes),
      mem_available_bytes: asNumber(hm.mem_available_bytes),
      mem_used_percent: asNumber(hm.mem_used_percent),
    }
  }

  const capsRaw = Array.isArray(obj.capabilities) ? obj.capabilities : []
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    daemon,
    host_metrics: hostMetrics,
    systemd_probe: parseSystemdProbe(obj.systemd_probe, endpoint),
    journal_probe: parseJournalProbe(obj.journal_probe, endpoint),
    capabilities: capsRaw.map((c) => parseCollectorCapability(c, endpoint)),
  }
}

export function parseDomainHealthResponse(
  raw: unknown,
  endpoint = '/daemon/health/domains'
): DomainHealthResponse {
  const obj = requireRecord(raw, endpoint, 'DomainHealthResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    assessment: parseDomainAssessment(obj.assessment, endpoint),
  }
}

function parseNormalizedObservation(raw: unknown, endpoint: string): NormalizedObservation {
  const obj = requireRecord(raw, endpoint, 'NormalizedObservation')
  const freshness = parseFreshness(obj.freshness, endpoint)
  if (freshness === null) {
    throw new ApiClientError('malformed_response', "Missing required field 'freshness'", endpoint)
  }
  return {
    observation_id: requireString(obj, 'observation_id', endpoint),
    domain: parseDomain(obj.domain, endpoint),
    feature: requireString(obj, 'feature', endpoint),
    observation_type: requireString(obj, 'observation_type', endpoint),
    value: 'value' in obj ? obj.value : null,
    unit: asString(obj.unit),
    collected_at: requireString(obj, 'collected_at', endpoint),
    source_timestamp: asString(obj.source_timestamp),
    source_collector: requireString(obj, 'source_collector', endpoint),
    availability: parseFeatureAvailability(obj.availability, endpoint),
    availability_reason: asString(obj.availability_reason),
    freshness,
    confidence: parseConfidence(obj.confidence),
    provenance: asString(obj.provenance) ?? 'fi-daemon',
    fingerprint: requireString(obj, 'fingerprint', endpoint),
    correlation_key: asString(obj.correlation_key),
  }
}

export function parseObservationsResponse(
  raw: unknown,
  endpoint = '/daemon/observations'
): ObservationsResponse {
  const obj = requireRecord(raw, endpoint, 'ObservationsResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)
  if (!Array.isArray(obj.items)) {
    throw new ApiClientError('malformed_response', "Expected array field 'items'", endpoint)
  }
  const items = obj.items.map((item) => parseNormalizedObservation(item, endpoint))
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    count: asNumber(obj.count) ?? items.length,
    items,
  }
}

export function parseObservationDetailResponse(
  raw: unknown,
  endpoint = '/daemon/observations/{id}'
): ObservationDetailResponse {
  const obj = requireRecord(raw, endpoint, 'ObservationDetailResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    observation: parseNormalizedObservation(obj.observation, endpoint),
  }
}

export function parseJournalProbeResponse(
  raw: unknown,
  endpoint = '/daemon/probes/journal'
): JournalProbeResponse {
  const obj = requireRecord(raw, endpoint, 'JournalProbeResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    probe: parseJournalProbe(obj.probe, endpoint),
    capability: parseCollectorCapability(obj.capability, endpoint),
  }
}

export function parseCapabilitiesFreshnessResponse(
  raw: unknown,
  endpoint = '/daemon/capabilities/freshness'
): CapabilitiesFreshnessResponse {
  const obj = requireRecord(raw, endpoint, 'CapabilitiesFreshnessResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)
  if (!Array.isArray(obj.collectors)) {
    throw new ApiClientError('malformed_response', "Expected array field 'collectors'", endpoint)
  }
  const collectors: CapabilityFreshnessItem[] = obj.collectors.map((item) => {
    const rec = requireRecord(item, endpoint, 'CapabilityFreshnessItem')
    return {
      collector: requireString(rec, 'collector', endpoint),
      capability: parseCollectorCapability(rec.capability, endpoint),
      freshness: parseFreshness(rec.freshness, endpoint),
    }
  })
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    collectors,
  }
}

function parseIncidentRecord(raw: unknown, endpoint: string): IncidentRecord {
  const obj = requireRecord(raw, endpoint, 'IncidentRecord')
  const rawStatus = requireString(obj, 'status', endpoint)
  if (!INCIDENT_STATUS_SET.has(rawStatus)) {
    throw new ApiClientError('malformed_response', `Invalid incident status: ${rawStatus}`, endpoint)
  }
  return {
    incident_id: requireString(obj, 'incident_id', endpoint),
    fingerprint: requireString(obj, 'fingerprint', endpoint),
    rule_id: requireString(obj, 'rule_id', endpoint),
    domain: parseDomain(obj.domain, endpoint),
    severity: parseSeverity(obj.severity, endpoint),
    title: requireString(obj, 'title', endpoint),
    explanation: requireString(obj, 'explanation', endpoint),
    first_seen_at: requireString(obj, 'first_seen_at', endpoint),
    last_seen_at: requireString(obj, 'last_seen_at', endpoint),
    last_evaluated_at: requireString(obj, 'last_evaluated_at', endpoint),
    occurrence_count: asNumber(obj.occurrence_count) ?? 1,
    status: rawStatus as IncidentStatus,
    observation_ids: asStringArray(obj.observation_ids),
    provenance: asString(obj.provenance) ?? 'fi-daemon',
    confidence: parseConfidence(obj.confidence),
    correlation_key: asString(obj.correlation_key),
    resolved_at: asString(obj.resolved_at),
    healthy_streak: asNumber(obj.healthy_streak) ?? 0,
  }
}

export function parseIncidentsResponse(raw: unknown, endpoint = '/daemon/incidents'): IncidentsResponse {
  const obj = requireRecord(raw, endpoint, 'IncidentsResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)
  if (!Array.isArray(obj.items)) {
    throw new ApiClientError('malformed_response', "Expected array field 'items'", endpoint)
  }
  const items = obj.items.map((item) => parseIncidentRecord(item, endpoint))
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    count: asNumber(obj.count) ?? items.length,
    items,
  }
}

export function parseIncidentDetailResponse(
  raw: unknown,
  endpoint = '/daemon/incidents/{id}'
): IncidentDetailResponse {
  const obj = requireRecord(raw, endpoint, 'IncidentDetailResponse')
  rejectDaemonErrorEnvelope(obj, endpoint)
  return {
    api_version: requireString(obj, 'api_version', endpoint),
    mode: requireString(obj, 'mode', endpoint),
    generated_at: requireString(obj, 'generated_at', endpoint),
    incident: parseIncidentRecord(obj.incident, endpoint),
  }
}
