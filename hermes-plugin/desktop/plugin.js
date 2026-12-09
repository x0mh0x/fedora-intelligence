// Fedora Intelligence — Hermes Desktop Plugin (M1-D1 Built Artifact)
// Built deterministically from hermes-plugin/desktop-src via esbuild.
// Strictly read-only. External imports ONLY: @hermes/plugin-sdk, react, react/jsx-runtime.

// src/plugin.tsx
import { ROUTES_AREA, SIDEBAR_NAV_AREA } from "@hermes/plugin-sdk";

// src/state/navigation.ts
import { atom } from "@hermes/plugin-sdk";
var NAV_TABS = [
  {
    id: "overview",
    label: "Overview",
    description: "System health summary across all six Fedora intelligence domains"
  },
  {
    id: "domains",
    label: "Domains",
    description: "Dedicated Hardware, Power, Storage, Network, Security, and Services explorers"
  },
  {
    id: "incidents",
    label: "Incidents",
    description: "Active and historical correlated incidents with backend provenance"
  },
  {
    id: "observations",
    label: "Observations",
    description: "Normalized read-only telemetry records with availability and freshness context"
  },
  {
    id: "collectors",
    label: "Collectors",
    description: "Collector availability, cadence, freshness, and permission boundaries"
  }
];
var INITIAL_LIVE_STATE = {
  socketCount: 0,
  eventBusCount: 0,
  lastSeq: null,
  lastTimestamp: null,
  lastSource: "none"
};
var $activeTab = atom("overview");
var $selectedDomain = atom("hardware");
var $selectedIncidentId = atom(null);
var $selectedObservationId = atom(null);
var $selectedCollector = atom(null);
var $observationDomainFilter = atom("all");
var $liveState = atom(INITIAL_LIVE_STATE);
function setActiveTab(tab) {
  $activeTab.set(tab);
}
function openDomain(domain) {
  $selectedDomain.set(domain);
  $activeTab.set("domains");
}
function openIncidentDetail(incidentId) {
  $selectedIncidentId.set(incidentId);
  $activeTab.set("incidents");
}
function openObservationDetail(observationId, domain) {
  $selectedObservationId.set(observationId);
  if (domain) {
    $observationDomainFilter.set(domain);
  }
  $activeTab.set("observations");
}
function recordLiveTick(source, payload) {
  const current = $liveState.get();
  $liveState.set({
    socketCount: current.socketCount + (source === "socket" ? 1 : 0),
    eventBusCount: current.eventBusCount + (source === "event-bus" ? 1 : 0),
    lastSeq: typeof payload?.seq === "number" ? payload.seq : current.lastSeq,
    lastTimestamp: typeof payload?.timestamp === "string" ? payload.timestamp : current.lastTimestamp,
    lastSource: source
  });
}
function resetPluginState() {
  $activeTab.set("overview");
  $selectedDomain.set("hardware");
  $selectedIncidentId.set(null);
  $selectedObservationId.set(null);
  $selectedCollector.set(null);
  $observationDomainFilter.set("all");
  $liveState.set(INITIAL_LIVE_STATE);
}

// src/views/IntelligenceShell.tsx
import { host, useValue } from "@hermes/plugin-sdk";

// src/api/queries.ts
import { useQuery } from "@hermes/plugin-sdk";
import { useMemo } from "react";

// src/api/types.ts
var ALL_DOMAINS = [
  "hardware",
  "power",
  "storage",
  "network",
  "security",
  "services"
];
var ALL_SEVERITIES = [
  "healthy",
  "info",
  "attention",
  "warning",
  "critical",
  "unknown"
];
var ALL_COLLECTOR_STATUSES = ["available", "degraded", "unavailable"];
var ALL_FEATURE_AVAILABILITIES = [
  "available",
  "unsupported",
  "not_detected",
  "permission_limited",
  "dependency_missing",
  "temporarily_unavailable",
  "disabled_by_policy",
  "unknown"
];
var ApiClientError = class extends Error {
  kind;
  statusCode;
  endpoint;
  constructor(kind, message, endpoint, statusCode = null) {
    super(message);
    this.name = "ApiClientError";
    this.kind = kind;
    this.statusCode = statusCode;
    this.endpoint = endpoint;
  }
};

// src/api/validation.ts
var DOMAIN_SET = new Set(ALL_DOMAINS);
var SEVERITY_SET = new Set(ALL_SEVERITIES);
var COLLECTOR_STATUS_SET = new Set(ALL_COLLECTOR_STATUSES);
var FEATURE_AVAILABILITY_SET = new Set(ALL_FEATURE_AVAILABILITIES);
var CONFIDENCE_SET = /* @__PURE__ */ new Set(["high", "medium", "low"]);
var INCIDENT_STATUS_SET = /* @__PURE__ */ new Set(["active", "acknowledged", "resolved"]);
function isRecord(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function asString(v) {
  return typeof v === "string" ? v : null;
}
function asNumber(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function asBool(v) {
  return typeof v === "boolean" ? v : null;
}
function asStringArray(v) {
  if (!Array.isArray(v)) return [];
  return v.filter((item) => typeof item === "string");
}
function requireRecord(v, endpoint, label) {
  if (!isRecord(v)) {
    throw new ApiClientError("malformed_response", `Expected object for ${label}`, endpoint);
  }
  return v;
}
function requireString(obj, key, endpoint) {
  const val = asString(obj[key]);
  if (val === null) {
    throw new ApiClientError("malformed_response", `Missing or invalid string field '${key}'`, endpoint);
  }
  return val;
}
function requireNumber(obj, key, endpoint) {
  const val = asNumber(obj[key]);
  if (val === null) {
    throw new ApiClientError("malformed_response", `Missing or invalid numeric field '${key}'`, endpoint);
  }
  return val;
}
function requireBool(obj, key, endpoint) {
  const val = asBool(obj[key]);
  if (val === null) {
    throw new ApiClientError("malformed_response", `Missing or invalid boolean field '${key}'`, endpoint);
  }
  return val;
}
function parseSeverity(v, endpoint) {
  if (typeof v === "string" && SEVERITY_SET.has(v)) {
    return v;
  }
  throw new ApiClientError("malformed_response", `Invalid health severity: ${String(v)}`, endpoint);
}
function parseDomain(v, endpoint) {
  if (typeof v === "string" && DOMAIN_SET.has(v)) {
    return v;
  }
  throw new ApiClientError("malformed_response", `Invalid domain name: ${String(v)}`, endpoint);
}
function parseConfidence(v) {
  return typeof v === "string" && CONFIDENCE_SET.has(v) ? v : "low";
}
function parseCollectorStatus(v, endpoint) {
  if (typeof v === "string" && COLLECTOR_STATUS_SET.has(v)) {
    return v;
  }
  throw new ApiClientError("malformed_response", `Invalid collector status: ${String(v)}`, endpoint);
}
function parseFeatureAvailability(v, endpoint) {
  if (typeof v === "string" && FEATURE_AVAILABILITY_SET.has(v)) {
    return v;
  }
  throw new ApiClientError("malformed_response", `Invalid feature availability: ${String(v)}`, endpoint);
}
function parseSystemdProbe(raw, endpoint) {
  if (!isRecord(raw)) return null;
  return {
    collected_at: asString(raw.collected_at) ?? "",
    system_bus_reachable: asBool(raw.system_bus_reachable) ?? false,
    user_bus_reachable: asBool(raw.user_bus_reachable) ?? false,
    system_state: asString(raw.system_state),
    failed_system_units_count: asNumber(raw.failed_system_units_count),
    failed_user_units_count: asNumber(raw.failed_user_units_count),
    hermes_gateway_active_state: asString(raw.hermes_gateway_active_state),
    hermes_gateway_sub_state: asString(raw.hermes_gateway_sub_state)
  };
}
function parseJournalProbe(raw, endpoint) {
  if (!isRecord(raw)) return null;
  const scopeRaw = asString(raw.journal_scope);
  const journal_scope = scopeRaw === "auto" ? "auto" : "user_only";
  return {
    collected_at: asString(raw.collected_at) ?? "",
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
    boot_id: asString(raw.boot_id)
  };
}
function parseCollectorCapability(raw, endpoint) {
  const obj = requireRecord(raw, endpoint, "CollectorCapability");
  return {
    collector: requireString(obj, "collector", endpoint),
    status: parseCollectorStatus(obj.status, endpoint),
    reason: asString(obj.reason),
    missing_permissions: asStringArray(obj.missing_permissions),
    available_features: asStringArray(obj.available_features),
    unavailable_features: asStringArray(obj.unavailable_features),
    last_checked_at: requireString(obj, "last_checked_at", endpoint)
  };
}
function parseFreshness(raw, endpoint) {
  if (raw === null || raw === void 0) return null;
  const obj = requireRecord(raw, endpoint, "ObservationFreshness");
  return {
    collected_at: asString(obj.collected_at),
    last_success_at: asString(obj.last_success_at),
    age_seconds: asNumber(obj.age_seconds),
    stale: requireBool(obj, "stale", endpoint),
    stale_after_seconds: requireNumber(obj, "stale_after_seconds", endpoint),
    interval_seconds: requireNumber(obj, "interval_seconds", endpoint),
    consecutive_failures: asNumber(obj.consecutive_failures) ?? 0,
    last_duration_ms: asNumber(obj.last_duration_ms),
    last_error: asString(obj.last_error)
  };
}
function parseHealthFinding(raw, endpoint) {
  const obj = requireRecord(raw, endpoint, "HealthFinding");
  return {
    rule_id: requireString(obj, "rule_id", endpoint),
    domain: parseDomain(obj.domain, endpoint),
    severity: parseSeverity(obj.severity, endpoint),
    is_incident_candidate: asBool(obj.is_incident_candidate) ?? false,
    title: requireString(obj, "title", endpoint),
    explanation: requireString(obj, "explanation", endpoint),
    fingerprint: requireString(obj, "fingerprint", endpoint),
    correlation_key: asString(obj.correlation_key),
    observation_ids: asStringArray(obj.observation_ids),
    confidence: parseConfidence(obj.confidence),
    provenance: asString(obj.provenance) ?? "fi-daemon",
    evidence: isRecord(obj.evidence) ? obj.evidence : {}
  };
}
function parseDomainAssessment(raw, endpoint) {
  const obj = requireRecord(raw, endpoint, "DomainHealthAssessment");
  const rawFindings = Array.isArray(obj.findings) ? obj.findings : [];
  return {
    domain: parseDomain(obj.domain, endpoint),
    severity: parseSeverity(obj.severity, endpoint),
    evaluated_at: requireString(obj, "evaluated_at", endpoint),
    confidence: parseConfidence(obj.confidence),
    stale: asBool(obj.stale) ?? false,
    data_quality_notes: asStringArray(obj.data_quality_notes),
    findings: rawFindings.map((f) => parseHealthFinding(f, endpoint)),
    observation_count: asNumber(obj.observation_count) ?? 0,
    summary: requireString(obj, "summary", endpoint)
  };
}
function isDetailResourceEndpoint(endpoint) {
  return endpoint.startsWith("/daemon/incidents/") && endpoint !== "/daemon/incidents/history" || endpoint.startsWith("/daemon/observations/");
}
function classifyRestError(err, endpoint) {
  if (err instanceof ApiClientError) {
    return err;
  }
  if (isRecord(err)) {
    const code = asString(err.error_code);
    const msg = asString(err.message) ?? "Request failed";
    const status = asNumber(err.status) ?? asNumber(err.statusCode);
    if (code === "daemon_offline" || code === "daemon_unreachable" || err.daemon_online === false) {
      return new ApiClientError("daemon_offline", msg, endpoint, status ?? 503);
    }
    if (code === "not_found") {
      return new ApiClientError("not_found", msg, endpoint, status ?? 404);
    }
    if (status !== null) {
      return errorFromHttpStatus(status, msg, endpoint);
    }
  }
  const text = err instanceof Error ? err.message : String(err ?? "Unknown error");
  const lower = text.toLowerCase();
  if (lower.includes("daemon_offline") || lower.includes("daemon_unreachable") || lower.includes("503")) {
    return new ApiClientError("daemon_offline", text, endpoint, 503);
  }
  if (lower.includes("502") || lower.includes("bad gateway") || lower.includes("invalid_daemon_response")) {
    return new ApiClientError("upstream_error", text, endpoint, 502);
  }
  if (lower.includes("401") || lower.includes("unauthorized")) {
    return new ApiClientError("unauthorized", text, endpoint, 401);
  }
  if (lower.includes("404") || lower.includes("not found")) {
    const kind = isDetailResourceEndpoint(endpoint) ? "not_found" : "plugin_disabled";
    return new ApiClientError(kind, text, endpoint, 404);
  }
  if (lower.includes("400") || lower.includes("bad request") || lower.includes("validation_error")) {
    return new ApiClientError("bad_request", text, endpoint, 400);
  }
  if (lower.includes("timeout") || lower.includes("timed out") || lower.includes("network") || lower.includes("econnrefused") || lower.includes("failed to fetch")) {
    return new ApiClientError("timeout_or_network", text, endpoint, null);
  }
  if (lower.includes("json") || lower.includes("unexpected token")) {
    return new ApiClientError("malformed_response", text, endpoint, null);
  }
  return new ApiClientError("unknown_error", text, endpoint, null);
}
function errorFromHttpStatus(status, message, endpoint) {
  if (status === 404) {
    const kind = isDetailResourceEndpoint(endpoint) ? "not_found" : "plugin_disabled";
    return new ApiClientError(kind, message, endpoint, 404);
  }
  const kindMap = {
    400: "bad_request",
    401: "unauthorized",
    502: "upstream_error",
    503: "daemon_offline"
  };
  return new ApiClientError(kindMap[status] ?? "unknown_error", message, endpoint, status);
}
function rejectDaemonErrorEnvelope(obj, endpoint) {
  if (obj.daemon_online === false) {
    const code = asString(obj.error_code);
    const msg = asString(obj.message) ?? "Fedora Intelligence daemon is offline";
    const kind = code === "invalid_daemon_response" ? "upstream_error" : "daemon_offline";
    throw new ApiClientError(kind, msg, endpoint, kind === "upstream_error" ? 502 : 503);
  }
  if (typeof obj.error_code === "string" && !("api_version" in obj && "domains" in obj)) {
    const msg = asString(obj.message) ?? obj.error_code;
    if (obj.error_code === "not_found") {
      throw new ApiClientError("not_found", msg, endpoint, 404);
    }
    throw new ApiClientError("bad_request", msg, endpoint, 400);
  }
}
function parsePingResponse(raw, endpoint = "/ping") {
  const obj = requireRecord(raw, endpoint, "PingResponse");
  const daemonRaw = isRecord(obj.daemon) ? obj.daemon : {};
  return {
    ok: requireBool(obj, "ok", endpoint),
    plugin: requireString(obj, "plugin", endpoint),
    version: requireString(obj, "version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    stage: asString(obj.stage) ?? "M1-A",
    timestamp: requireString(obj, "timestamp", endpoint),
    daemon: {
      online: asBool(daemonRaw.online) ?? false,
      status: asString(daemonRaw.status),
      api_version: asString(daemonRaw.api_version),
      mode: asString(daemonRaw.mode),
      stage: asString(daemonRaw.stage),
      reason: asString(daemonRaw.reason)
    }
  };
}
function parseSystemHealthAssessment(raw, endpoint = "/daemon/health/system") {
  const obj = requireRecord(raw, endpoint, "SystemHealthAssessment");
  rejectDaemonErrorEnvelope(obj, endpoint);
  const rawDomains = requireRecord(obj.domains, endpoint, "SystemHealthAssessment.domains");
  const domains = {};
  for (const domain of ALL_DOMAINS) {
    const entry = rawDomains[domain];
    if (entry === void 0) {
      throw new ApiClientError("malformed_response", `Missing domain '${domain}' in system health`, endpoint);
    }
    domains[domain] = parseDomainAssessment(entry, endpoint);
  }
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    evaluated_at: requireString(obj, "evaluated_at", endpoint),
    overall_severity: parseSeverity(obj.overall_severity, endpoint),
    confidence: parseConfidence(obj.confidence),
    psi_thresholds_enabled: asBool(obj.psi_thresholds_enabled) ?? false,
    domains,
    active_incident_count: asNumber(obj.active_incident_count) ?? 0,
    summary: requireString(obj, "summary", endpoint)
  };
}
function parseOverviewResponse(raw, endpoint = "/daemon/overview") {
  const obj = requireRecord(raw, endpoint, "OverviewResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  const daemonObj = requireRecord(obj.daemon, endpoint, "OverviewResponse.daemon");
  const rawCollectors = isRecord(daemonObj.collectors_summary) ? daemonObj.collectors_summary : {};
  const collectorsSummary = {};
  for (const [k, v] of Object.entries(rawCollectors)) {
    if (typeof v === "string" && COLLECTOR_STATUS_SET.has(v)) {
      collectorsSummary[k] = v;
    }
  }
  const rawStatus = asString(daemonObj.status);
  const daemonStatus = rawStatus === "healthy" || rawStatus === "degraded" || rawStatus === "starting" ? rawStatus : "degraded";
  const daemon = {
    api_version: requireString(daemonObj, "api_version", endpoint),
    daemon_version: requireString(daemonObj, "daemon_version", endpoint),
    stage: asString(daemonObj.stage) ?? "M1-B",
    mode: requireString(daemonObj, "mode", endpoint),
    status: daemonStatus,
    pid: requireNumber(daemonObj, "pid", endpoint),
    uid: requireNumber(daemonObj, "uid", endpoint),
    started_at: requireString(daemonObj, "started_at", endpoint),
    uptime_seconds: requireNumber(daemonObj, "uptime_seconds", endpoint),
    db_schema_version: requireNumber(daemonObj, "db_schema_version", endpoint),
    db_wal_mode: requireBool(daemonObj, "db_wal_mode", endpoint),
    dbus_registered: requireBool(daemonObj, "dbus_registered", endpoint),
    socket_path: asString(daemonObj.socket_path) ?? "",
    buffered_metrics_count: asNumber(daemonObj.buffered_metrics_count) ?? 0,
    collectors_summary: collectorsSummary
  };
  let hostMetrics = null;
  if (isRecord(obj.host_metrics)) {
    const hm = obj.host_metrics;
    hostMetrics = {
      collected_at: asString(hm.collected_at) ?? requireString(obj, "generated_at", endpoint),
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
      mem_used_percent: asNumber(hm.mem_used_percent)
    };
  }
  const capsRaw = Array.isArray(obj.capabilities) ? obj.capabilities : [];
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    daemon,
    host_metrics: hostMetrics,
    systemd_probe: parseSystemdProbe(obj.systemd_probe, endpoint),
    journal_probe: parseJournalProbe(obj.journal_probe, endpoint),
    capabilities: capsRaw.map((c) => parseCollectorCapability(c, endpoint))
  };
}
function parseDomainHealthResponse(raw, endpoint = "/daemon/health/domains") {
  const obj = requireRecord(raw, endpoint, "DomainHealthResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    assessment: parseDomainAssessment(obj.assessment, endpoint)
  };
}
function parseNormalizedObservation(raw, endpoint) {
  const obj = requireRecord(raw, endpoint, "NormalizedObservation");
  const freshness = parseFreshness(obj.freshness, endpoint);
  if (freshness === null) {
    throw new ApiClientError("malformed_response", "Missing required field 'freshness'", endpoint);
  }
  return {
    observation_id: requireString(obj, "observation_id", endpoint),
    domain: parseDomain(obj.domain, endpoint),
    feature: requireString(obj, "feature", endpoint),
    observation_type: requireString(obj, "observation_type", endpoint),
    value: "value" in obj ? obj.value : null,
    unit: asString(obj.unit),
    collected_at: requireString(obj, "collected_at", endpoint),
    source_timestamp: asString(obj.source_timestamp),
    source_collector: requireString(obj, "source_collector", endpoint),
    availability: parseFeatureAvailability(obj.availability, endpoint),
    availability_reason: asString(obj.availability_reason),
    freshness,
    confidence: parseConfidence(obj.confidence),
    provenance: asString(obj.provenance) ?? "fi-daemon",
    fingerprint: requireString(obj, "fingerprint", endpoint),
    correlation_key: asString(obj.correlation_key)
  };
}
function parseObservationsResponse(raw, endpoint = "/daemon/observations") {
  const obj = requireRecord(raw, endpoint, "ObservationsResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  if (!Array.isArray(obj.items)) {
    throw new ApiClientError("malformed_response", "Expected array field 'items'", endpoint);
  }
  const items = obj.items.map((item) => parseNormalizedObservation(item, endpoint));
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    count: asNumber(obj.count) ?? items.length,
    items
  };
}
function parseObservationDetailResponse(raw, endpoint = "/daemon/observations/{id}") {
  const obj = requireRecord(raw, endpoint, "ObservationDetailResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    observation: parseNormalizedObservation(obj.observation, endpoint)
  };
}
function parseJournalProbeResponse(raw, endpoint = "/daemon/probes/journal") {
  const obj = requireRecord(raw, endpoint, "JournalProbeResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    probe: parseJournalProbe(obj.probe, endpoint),
    capability: parseCollectorCapability(obj.capability, endpoint)
  };
}
function parseCapabilitiesFreshnessResponse(raw, endpoint = "/daemon/capabilities/freshness") {
  const obj = requireRecord(raw, endpoint, "CapabilitiesFreshnessResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  if (!Array.isArray(obj.collectors)) {
    throw new ApiClientError("malformed_response", "Expected array field 'collectors'", endpoint);
  }
  const collectors = obj.collectors.map((item) => {
    const rec = requireRecord(item, endpoint, "CapabilityFreshnessItem");
    return {
      collector: requireString(rec, "collector", endpoint),
      capability: parseCollectorCapability(rec.capability, endpoint),
      freshness: parseFreshness(rec.freshness, endpoint)
    };
  });
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    collectors
  };
}
function parseIncidentRecord(raw, endpoint) {
  const obj = requireRecord(raw, endpoint, "IncidentRecord");
  const rawStatus = requireString(obj, "status", endpoint);
  if (!INCIDENT_STATUS_SET.has(rawStatus)) {
    throw new ApiClientError("malformed_response", `Invalid incident status: ${rawStatus}`, endpoint);
  }
  return {
    incident_id: requireString(obj, "incident_id", endpoint),
    fingerprint: requireString(obj, "fingerprint", endpoint),
    rule_id: requireString(obj, "rule_id", endpoint),
    domain: parseDomain(obj.domain, endpoint),
    severity: parseSeverity(obj.severity, endpoint),
    title: requireString(obj, "title", endpoint),
    explanation: requireString(obj, "explanation", endpoint),
    first_seen_at: requireString(obj, "first_seen_at", endpoint),
    last_seen_at: requireString(obj, "last_seen_at", endpoint),
    last_evaluated_at: requireString(obj, "last_evaluated_at", endpoint),
    occurrence_count: asNumber(obj.occurrence_count) ?? 1,
    status: rawStatus,
    observation_ids: asStringArray(obj.observation_ids),
    provenance: asString(obj.provenance) ?? "fi-daemon",
    confidence: parseConfidence(obj.confidence),
    correlation_key: asString(obj.correlation_key),
    resolved_at: asString(obj.resolved_at),
    healthy_streak: asNumber(obj.healthy_streak) ?? 0
  };
}
function parseIncidentsResponse(raw, endpoint = "/daemon/incidents") {
  const obj = requireRecord(raw, endpoint, "IncidentsResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  if (!Array.isArray(obj.items)) {
    throw new ApiClientError("malformed_response", "Expected array field 'items'", endpoint);
  }
  const items = obj.items.map((item) => parseIncidentRecord(item, endpoint));
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    count: asNumber(obj.count) ?? items.length,
    items
  };
}
function parseIncidentDetailResponse(raw, endpoint = "/daemon/incidents/{id}") {
  const obj = requireRecord(raw, endpoint, "IncidentDetailResponse");
  rejectDaemonErrorEnvelope(obj, endpoint);
  return {
    api_version: requireString(obj, "api_version", endpoint),
    mode: requireString(obj, "mode", endpoint),
    generated_at: requireString(obj, "generated_at", endpoint),
    incident: parseIncidentRecord(obj.incident, endpoint)
  };
}

// src/api/client.ts
var ALLOWED_READ_ONLY_ENDPOINTS = [
  "/ping",
  "/daemon/health/system",
  "/daemon/overview",
  "/daemon/capabilities",
  "/daemon/capabilities/freshness",
  "/daemon/incidents",
  "/daemon/incidents/history",
  "/daemon/observations",
  "/daemon/probes/journal"
];
var DOMAIN_SET2 = new Set(ALL_DOMAINS);
var SEVERITY_SET2 = new Set(ALL_SEVERITIES);
var INCIDENT_STATUS_SET2 = /* @__PURE__ */ new Set(["active", "acknowledged", "resolved"]);
var SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,96}$/;
function isValidResourceId(id) {
  return SAFE_ID_RE.test(id) && !id.includes("..");
}
function isAllowedReadOnlyPath(path) {
  if (!path.startsWith("/") || path.includes("..") || path.includes("://")) {
    return false;
  }
  const qIndex = path.indexOf("?");
  const basePath = qIndex === -1 ? path : path.slice(0, qIndex);
  const queryStr = qIndex === -1 ? "" : path.slice(qIndex + 1);
  if (ALLOWED_READ_ONLY_ENDPOINTS.includes(basePath)) {
    if (queryStr.length > 0) {
      const params = new URLSearchParams(queryStr);
      if (basePath === "/daemon/observations") {
        const domain = params.get("domain");
        if (domain !== null && !DOMAIN_SET2.has(domain)) return false;
        const feature = params.get("feature");
        if (feature !== null && (feature.length === 0 || feature.length > 128)) return false;
      } else if (basePath === "/daemon/incidents" || basePath === "/daemon/incidents/history") {
        const domain = params.get("domain");
        if (domain !== null && !DOMAIN_SET2.has(domain)) return false;
        const severity = params.get("severity");
        if (severity !== null && !SEVERITY_SET2.has(severity)) return false;
        const status = params.get("status");
        if (status !== null) {
          if (basePath !== "/daemon/incidents/history" || !INCIDENT_STATUS_SET2.has(status)) {
            return false;
          }
        }
      }
    }
    return true;
  }
  if (basePath.startsWith("/daemon/health/domains/")) {
    if (queryStr.length > 0) return false;
    const domain = basePath.slice("/daemon/health/domains/".length);
    return DOMAIN_SET2.has(domain);
  }
  if (basePath.startsWith("/daemon/incidents/")) {
    if (queryStr.length > 0) return false;
    const id = basePath.slice("/daemon/incidents/".length);
    return isValidResourceId(id);
  }
  if (basePath.startsWith("/daemon/observations/")) {
    if (queryStr.length > 0) return false;
    const id = basePath.slice("/daemon/observations/".length);
    return isValidResourceId(id);
  }
  return false;
}
function clampLimit(val, fallback, max) {
  const n = typeof val === "number" && Number.isFinite(val) ? val : fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}
function createApiClient(rest) {
  async function getValidated(path, parser) {
    if (!isAllowedReadOnlyPath(path)) {
      throw new ApiClientError(
        "bad_request",
        `Disallowed non-canonical API path: ${path}`,
        path,
        400
      );
    }
    try {
      const raw = await rest(path);
      return parser(raw, path);
    } catch (err) {
      throw classifyRestError(err, path);
    }
  }
  return {
    getPing: () => getValidated("/ping", parsePingResponse),
    getSystemHealth: () => getValidated("/daemon/health/system", parseSystemHealthAssessment),
    getDomainHealth: (domain) => {
      if (!DOMAIN_SET2.has(domain)) {
        return Promise.reject(
          new ApiClientError("bad_request", `Unsupported domain: ${String(domain)}`, "/daemon/health/domains", 400)
        );
      }
      return getValidated(`/daemon/health/domains/${domain}`, parseDomainHealthResponse);
    },
    getDomainObservations: (domain, limit = 100) => {
      if (!DOMAIN_SET2.has(domain)) {
        return Promise.reject(
          new ApiClientError("bad_request", `Unsupported domain: ${String(domain)}`, "/daemon/observations", 400)
        );
      }
      const safeLimit = clampLimit(limit, 100, 500);
      return getValidated(
        `/daemon/observations?domain=${domain}&limit=${safeLimit}`,
        parseObservationsResponse
      );
    },
    getObservations: (filter = {}) => {
      const params = new URLSearchParams();
      if (filter.domain !== void 0) {
        if (!DOMAIN_SET2.has(filter.domain)) {
          return Promise.reject(
            new ApiClientError("bad_request", `Unsupported domain: ${String(filter.domain)}`, "/daemon/observations", 400)
          );
        }
        params.set("domain", filter.domain);
      }
      const trimmedFeature = filter.feature?.trim();
      if (trimmedFeature) {
        if (trimmedFeature.length > 128) {
          return Promise.reject(
            new ApiClientError("bad_request", "Feature filter exceeds 128 characters", "/daemon/observations", 400)
          );
        }
        params.set("feature", trimmedFeature);
      }
      params.set("limit", String(clampLimit(filter.limit, 100, 500)));
      return getValidated(`/daemon/observations?${params.toString()}`, parseObservationsResponse);
    },
    getObservationDetail: (observationId) => {
      if (!isValidResourceId(observationId)) {
        return Promise.reject(
          new ApiClientError("bad_request", "Invalid observation identifier", "/daemon/observations/{id}", 400)
        );
      }
      return getValidated(`/daemon/observations/${observationId}`, parseObservationDetailResponse);
    },
    getOverview: () => getValidated("/daemon/overview", parseOverviewResponse),
    getCapabilitiesFreshness: () => getValidated("/daemon/capabilities/freshness", parseCapabilitiesFreshnessResponse),
    getActiveIncidents: (limitOrFilter = 10) => {
      const filter = typeof limitOrFilter === "number" ? { limit: limitOrFilter } : limitOrFilter;
      const params = new URLSearchParams();
      if (filter.domain !== void 0) {
        if (!DOMAIN_SET2.has(filter.domain)) {
          return Promise.reject(
            new ApiClientError("bad_request", `Unsupported domain: ${String(filter.domain)}`, "/daemon/incidents", 400)
          );
        }
        params.set("domain", filter.domain);
      }
      if (filter.severity !== void 0) {
        if (!SEVERITY_SET2.has(filter.severity)) {
          return Promise.reject(
            new ApiClientError("bad_request", `Unsupported severity: ${String(filter.severity)}`, "/daemon/incidents", 400)
          );
        }
        params.set("severity", filter.severity);
      }
      params.set("limit", String(clampLimit(filter.limit, 50, 200)));
      return getValidated(`/daemon/incidents?${params.toString()}`, parseIncidentsResponse);
    },
    getIncidentHistory: (filter = {}) => {
      const params = new URLSearchParams();
      if (filter.domain !== void 0) {
        if (!DOMAIN_SET2.has(filter.domain)) {
          return Promise.reject(
            new ApiClientError("bad_request", `Unsupported domain: ${String(filter.domain)}`, "/daemon/incidents/history", 400)
          );
        }
        params.set("domain", filter.domain);
      }
      if (filter.status !== void 0) {
        if (!INCIDENT_STATUS_SET2.has(filter.status)) {
          return Promise.reject(
            new ApiClientError("bad_request", `Unsupported status: ${String(filter.status)}`, "/daemon/incidents/history", 400)
          );
        }
        params.set("status", filter.status);
      }
      if (filter.severity !== void 0) {
        if (!SEVERITY_SET2.has(filter.severity)) {
          return Promise.reject(
            new ApiClientError("bad_request", `Unsupported severity: ${String(filter.severity)}`, "/daemon/incidents/history", 400)
          );
        }
        params.set("severity", filter.severity);
      }
      params.set("limit", String(clampLimit(filter.limit, 50, 200)));
      return getValidated(`/daemon/incidents/history?${params.toString()}`, parseIncidentsResponse);
    },
    getIncidentDetail: (incidentId) => {
      if (!isValidResourceId(incidentId)) {
        return Promise.reject(
          new ApiClientError("bad_request", "Invalid incident identifier", "/daemon/incidents/{id}", 400)
        );
      }
      return getValidated(`/daemon/incidents/${incidentId}`, parseIncidentDetailResponse);
    },
    getJournalProbe: () => getValidated("/daemon/probes/journal", parseJournalProbeResponse)
  };
}

// src/api/queries.ts
var POLL_INTERVAL_MS = 3e4;
var STALE_TIME_MS = 15e3;
var INCIDENTS_POLL_INTERVAL_MS = 3e4;
var INCIDENT_HISTORY_POLL_INTERVAL_MS = 12e4;
var OBSERVATIONS_POLL_INTERVAL_MS = 6e4;
var COLLECTORS_POLL_INTERVAL_MS = 3e4;
var JOURNAL_POLL_INTERVAL_MS = 3e5;
var DOMAIN_POLL_INTERVAL_MS = {
  hardware: 15e3,
  power: 3e4,
  storage: 3e5,
  network: 6e4,
  security: 6e4,
  services: 3e4
};
function queryKeys(source) {
  return {
    ping: [source, "fi-ping"],
    systemHealth: [source, "fi-system-health"],
    domainHealth: (domain) => [source, "fi-domain-health", domain],
    domainObservations: (domain, limit) => [source, "fi-domain-observations", domain, limit],
    observations: (domain, feature, limit) => [source, "fi-observations", domain, feature, limit],
    observationDetail: (observationId) => [source, "fi-observation-detail", observationId],
    overview: [source, "fi-overview"],
    capabilitiesFreshness: [source, "fi-capabilities-freshness"],
    activeIncidents: (limit, domain = "all", severity = "all") => domain === "all" && severity === "all" ? [source, "fi-incidents-active", limit] : [source, "fi-incidents-active", limit, domain, severity],
    incidentHistory: (domain, status, severity, limit) => [source, "fi-incidents-history", domain, status, severity, limit],
    incidentDetail: (incidentId) => [source, "fi-incident-detail", incidentId],
    journalProbe: [source, "fi-journal-probe"]
  };
}
function useApiClient(ctx) {
  return useMemo(() => createApiClient(ctx.rest), [ctx.rest]);
}
function usePingQuery(ctx, enabled = true) {
  const api = useApiClient(ctx);
  return useQuery({
    queryKey: queryKeys(ctx.source).ping,
    queryFn: () => api.getPing(),
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useSystemHealthQuery(ctx, enabled = true) {
  const api = useApiClient(ctx);
  return useQuery({
    queryKey: queryKeys(ctx.source).systemHealth,
    queryFn: () => api.getSystemHealth(),
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useDomainHealthQuery(ctx, domain, enabled = true) {
  const api = useApiClient(ctx);
  const interval = DOMAIN_POLL_INTERVAL_MS[domain];
  return useQuery({
    queryKey: queryKeys(ctx.source).domainHealth(domain),
    queryFn: () => api.getDomainHealth(domain),
    refetchInterval: enabled ? interval : false,
    staleTime: Math.min(STALE_TIME_MS, interval),
    retry: false,
    enabled
  });
}
function useDomainObservationsQuery(ctx, domain, limit = 100, enabled = true) {
  const api = useApiClient(ctx);
  const interval = DOMAIN_POLL_INTERVAL_MS[domain];
  return useQuery({
    queryKey: queryKeys(ctx.source).domainObservations(domain, limit),
    queryFn: () => api.getDomainObservations(domain, limit),
    refetchInterval: enabled ? interval : false,
    staleTime: Math.min(STALE_TIME_MS, interval),
    retry: false,
    enabled
  });
}
function useObservationsQuery(ctx, filter, enabled = true) {
  const api = useApiClient(ctx);
  const domainKey = filter.domain ?? "all";
  const featureKey = filter.feature?.trim() ?? "";
  const limit = filter.limit ?? 100;
  return useQuery({
    queryKey: queryKeys(ctx.source).observations(domainKey, featureKey, limit),
    queryFn: () => api.getObservations({ ...filter, limit }),
    refetchInterval: enabled ? OBSERVATIONS_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useObservationDetailQuery(ctx, observationId, enabled = true) {
  const api = useApiClient(ctx);
  const isEnabled = enabled && observationId !== null && observationId.length > 0;
  return useQuery({
    queryKey: queryKeys(ctx.source).observationDetail(observationId ?? ""),
    queryFn: () => api.getObservationDetail(observationId ?? ""),
    refetchInterval: false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled: isEnabled
  });
}
function useOverviewQuery(ctx, enabled = true) {
  const api = useApiClient(ctx);
  return useQuery({
    queryKey: queryKeys(ctx.source).overview,
    queryFn: () => api.getOverview(),
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useCapabilitiesFreshnessQuery(ctx, enabled = true) {
  const api = useApiClient(ctx);
  return useQuery({
    queryKey: queryKeys(ctx.source).capabilitiesFreshness,
    queryFn: () => api.getCapabilitiesFreshness(),
    refetchInterval: enabled ? COLLECTORS_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useActiveIncidentsQuery(ctx, limitOrFilter = 50, enabled = true) {
  const api = useApiClient(ctx);
  const filter = typeof limitOrFilter === "number" ? { limit: limitOrFilter } : limitOrFilter;
  const limit = filter.limit ?? 50;
  const domainKey = filter.domain ?? "all";
  const severityKey = filter.severity ?? "all";
  return useQuery({
    queryKey: queryKeys(ctx.source).activeIncidents(limit, domainKey, severityKey),
    queryFn: () => api.getActiveIncidents({ ...filter, limit }),
    refetchInterval: enabled ? INCIDENTS_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useIncidentHistoryQuery(ctx, filter, enabled = true) {
  const api = useApiClient(ctx);
  const domainKey = filter.domain ?? "all";
  const statusKey = filter.status ?? "all";
  const severityKey = filter.severity ?? "all";
  const limit = filter.limit ?? 50;
  return useQuery({
    queryKey: queryKeys(ctx.source).incidentHistory(domainKey, statusKey, severityKey, limit),
    queryFn: () => api.getIncidentHistory({ ...filter, limit }),
    refetchInterval: enabled ? INCIDENT_HISTORY_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useIncidentDetailQuery(ctx, incidentId, enabled = true) {
  const api = useApiClient(ctx);
  const isEnabled = enabled && incidentId !== null && incidentId.length > 0;
  return useQuery({
    queryKey: queryKeys(ctx.source).incidentDetail(incidentId ?? ""),
    queryFn: () => api.getIncidentDetail(incidentId ?? ""),
    refetchInterval: false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled: isEnabled
  });
}
function useJournalProbeQuery(ctx, enabled = true) {
  const api = useApiClient(ctx);
  return useQuery({
    queryKey: queryKeys(ctx.source).journalProbe,
    queryFn: () => api.getJournalProbe(),
    refetchInterval: enabled ? JOURNAL_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}

// src/components/ActionButton.tsx
import { Button } from "@hermes/plugin-sdk";
import { jsx } from "react/jsx-runtime";
function ActionButton({
  intent = "secondary",
  size = "md",
  disabled = false,
  className = "",
  onClick,
  children
}) {
  const sizeClass = size === "sm" ? "fi-btn-sm" : "";
  return /* @__PURE__ */ jsx(
    Button,
    {
      variant: "ghost",
      disabled,
      onClick,
      className: `fi-btn fi-btn-${intent} ${sizeClass} ${className}`.trim(),
      children
    }
  );
}

// src/components/FreshnessBadge.tsx
import { StatusDot } from "@hermes/plugin-sdk";

// src/design/icons.tsx
import { jsx as jsx2, jsxs } from "react/jsx-runtime";
function SvgBase({
  size = 16,
  className = "",
  children
}) {
  return /* @__PURE__ */ jsx2(
    "svg",
    {
      width: size,
      height: size,
      viewBox: "0 0 20 20",
      fill: "none",
      stroke: "currentColor",
      strokeWidth: 1.6,
      strokeLinecap: "round",
      strokeLinejoin: "round",
      "aria-hidden": "true",
      className,
      style: { flexShrink: 0 },
      children
    }
  );
}
function FedoraEmblemIcon({ size = 18, className = "" }) {
  return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
    /* @__PURE__ */ jsx2("rect", { x: "3", y: "3", width: "14", height: "14", rx: "4" }),
    /* @__PURE__ */ jsx2("path", { d: "M8.5 13V8.2a2.2 2.2 0 0 1 4.4 0" }),
    /* @__PURE__ */ jsx2("path", { d: "M6.8 10.2h4.2" }),
    /* @__PURE__ */ jsx2("circle", { cx: "13.2", cy: "12.8", r: "1.1", fill: "currentColor", stroke: "none" })
  ] });
}
function DomainIcon({ domain, size = 16, className = "" }) {
  switch (domain) {
    case "hardware":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("rect", { x: "5", y: "5", width: "10", height: "10", rx: "2" }),
        /* @__PURE__ */ jsx2("rect", { x: "8", y: "8", width: "4", height: "4", rx: "0.5" }),
        /* @__PURE__ */ jsx2("path", { d: "M8 2.5V5M12 2.5V5M8 15v2.5M12 15v2.5M2.5 8H5M2.5 12H5M15 8h2.5M15 12h2.5" })
      ] });
    case "power":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("rect", { x: "2.5", y: "6", width: "13", height: "8", rx: "2" }),
        /* @__PURE__ */ jsx2("path", { d: "M17.5 8.5v3" }),
        /* @__PURE__ */ jsx2("path", { d: "M9.6 8 7.8 10.2h2.4L8.6 12.2" })
      ] });
    case "storage":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("rect", { x: "3", y: "4", width: "14", height: "5", rx: "1.5" }),
        /* @__PURE__ */ jsx2("rect", { x: "3", y: "11", width: "14", height: "5", rx: "1.5" }),
        /* @__PURE__ */ jsx2("circle", { cx: "6.2", cy: "6.5", r: "0.7", fill: "currentColor", stroke: "none" }),
        /* @__PURE__ */ jsx2("circle", { cx: "6.2", cy: "13.5", r: "0.7", fill: "currentColor", stroke: "none" }),
        /* @__PURE__ */ jsx2("path", { d: "M11.5 6.5h2.5M11.5 13.5h2.5" })
      ] });
    case "network":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("circle", { cx: "10", cy: "10", r: "7" }),
        /* @__PURE__ */ jsx2("path", { d: "M3.2 10h13.6" }),
        /* @__PURE__ */ jsx2("path", { d: "M10 3a10.5 10.5 0 0 1 0 14M10 3a10.5 10.5 0 0 0 0 14" })
      ] });
    case "security":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("path", { d: "M10 2.7 16 5.2v4.3c0 3.7-2.5 6.4-6 7.8-3.5-1.4-6-4.1-6-7.8V5.2L10 2.7Z" }),
        /* @__PURE__ */ jsx2("path", { d: "m7.5 10 1.7 1.7 3.4-3.4" })
      ] });
    case "services":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("circle", { cx: "6", cy: "6", r: "2.2" }),
        /* @__PURE__ */ jsx2("circle", { cx: "14", cy: "6", r: "2.2" }),
        /* @__PURE__ */ jsx2("circle", { cx: "10", cy: "14", r: "2.2" }),
        /* @__PURE__ */ jsx2("path", { d: "M8.2 6h3.6M7.2 8l1.8 4M12.8 8l-1.8 4" })
      ] });
  }
}
function TabIcon({ tab, size = 14, className = "" }) {
  switch (tab) {
    case "overview":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("rect", { x: "3", y: "3", width: "6", height: "6", rx: "1.5" }),
        /* @__PURE__ */ jsx2("rect", { x: "11", y: "3", width: "6", height: "6", rx: "1.5" }),
        /* @__PURE__ */ jsx2("rect", { x: "3", y: "11", width: "6", height: "6", rx: "1.5" }),
        /* @__PURE__ */ jsx2("rect", { x: "11", y: "11", width: "6", height: "6", rx: "1.5" })
      ] });
    case "domains":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("path", { d: "M10 3 17 6.5 10 10 3 6.5 10 3Z" }),
        /* @__PURE__ */ jsx2("path", { d: "M3 10.2 10 13.7 17 10.2" }),
        /* @__PURE__ */ jsx2("path", { d: "M3 13.7 10 17.2 17 13.7" })
      ] });
    case "incidents":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("path", { d: "M10 3.2 17 15.8H3L10 3.2Z" }),
        /* @__PURE__ */ jsx2("path", { d: "M10 8.2v3.4" }),
        /* @__PURE__ */ jsx2("circle", { cx: "10", cy: "13.8", r: "0.7", fill: "currentColor", stroke: "none" })
      ] });
    case "observations":
      return /* @__PURE__ */ jsx2(SvgBase, { size, className, children: /* @__PURE__ */ jsx2("path", { d: "M2.5 10.5h3l2-5 3.5 9 2-4h4.5" }) });
    case "collectors":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("circle", { cx: "10", cy: "10", r: "6.8" }),
        /* @__PURE__ */ jsx2("path", { d: "M10 6.2V10l2.8 1.8" })
      ] });
  }
}
function UiIcon({ name, size = 14, className = "" }) {
  switch (name) {
    case "lock":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("rect", { x: "4.5", y: "9", width: "11", height: "7.5", rx: "2" }),
        /* @__PURE__ */ jsx2("path", { d: "M7 9V6.5a3 3 0 0 1 6 0V9" })
      ] });
    case "refresh":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("path", { d: "M16 10a6 6 0 1 1-1.5-4" }),
        /* @__PURE__ */ jsx2("path", { d: "M16 4v2.8h-2.8" })
      ] });
    case "chevron-right":
      return /* @__PURE__ */ jsx2(SvgBase, { size, className, children: /* @__PURE__ */ jsx2("path", { d: "m7.5 5 5 5-5 5" }) });
    case "chevron-left":
      return /* @__PURE__ */ jsx2(SvgBase, { size, className, children: /* @__PURE__ */ jsx2("path", { d: "m12.5 5-5 5 5 5" }) });
    case "clock":
      return /* @__PURE__ */ jsxs(SvgBase, { size, className, children: [
        /* @__PURE__ */ jsx2("circle", { cx: "10", cy: "10", r: "7" }),
        /* @__PURE__ */ jsx2("path", { d: "M10 6.2V10l2.5 1.5" })
      ] });
    case "activity":
      return /* @__PURE__ */ jsx2(SvgBase, { size, className, children: /* @__PURE__ */ jsx2("path", { d: "M2.5 10h3l2-4.5 3.5 9 2-4.5h4.5" }) });
    case "close":
      return /* @__PURE__ */ jsx2(SvgBase, { size, className, children: /* @__PURE__ */ jsx2("path", { d: "m5.5 5.5 9 9M14.5 5.5l-9 9" }) });
  }
}

// src/components/FreshnessBadge.tsx
import { jsx as jsx3, jsxs as jsxs2 } from "react/jsx-runtime";
function formatAgeSeconds(ageSeconds) {
  if (ageSeconds === null || ageSeconds === void 0 || !Number.isFinite(ageSeconds) || ageSeconds < 0) {
    return "Unknown age";
  }
  if (ageSeconds < 5) return "Just now";
  if (ageSeconds < 60) return `${Math.round(ageSeconds)}s ago`;
  if (ageSeconds < 3600) {
    const mins = Math.floor(ageSeconds / 60);
    const secs = Math.round(ageSeconds % 60);
    return secs > 0 && mins < 10 ? `${mins}m ${secs}s ago` : `${mins}m ago`;
  }
  const hours = Math.floor(ageSeconds / 3600);
  return `${hours}h ago`;
}
function computeTimestampAgeSeconds(isoTimestamp, nowMs = Date.now()) {
  if (!isoTimestamp) return null;
  const parsed = Date.parse(isoTimestamp);
  if (Number.isNaN(parsed)) return null;
  return Math.max(0, (nowMs - parsed) / 1e3);
}
function FreshnessBadge({
  stale,
  ageSeconds,
  timestamp,
  nowMs,
  className = ""
}) {
  const resolvedAge = ageSeconds !== void 0 && ageSeconds !== null ? ageSeconds : computeTimestampAgeSeconds(timestamp, nowMs);
  const hasFreshness = stale !== null && stale !== void 0;
  const isStale = stale === true;
  const tone = !hasFreshness ? "muted" : isStale ? "warn" : "good";
  const stateLabel = !hasFreshness ? "Unknown freshness" : isStale ? "Stale" : "Fresh";
  const ageText = resolvedAge !== null ? formatAgeSeconds(resolvedAge) : null;
  return /* @__PURE__ */ jsxs2(
    "span",
    {
      "aria-label": ageText ? `${stateLabel}, updated ${ageText}` : stateLabel,
      className: `inline-flex items-center gap-1.5 text-xs tabular-nums text-(--fi-text-secondary) ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsx3(StatusDot, { tone }),
        /* @__PURE__ */ jsx3(UiIcon, { name: "clock", size: 12, className: "text-(--fi-text-muted)" }),
        /* @__PURE__ */ jsx3("span", { children: ageText ? `${stateLabel} \xB7 ${ageText}` : stateLabel })
      ]
    }
  );
}

// src/components/SeverityBadge.tsx
import { StatusDot as StatusDot2 } from "@hermes/plugin-sdk";
import { jsx as jsx4, jsxs as jsxs3 } from "react/jsx-runtime";
var SEVERITY_META = {
  healthy: {
    label: "Healthy",
    tone: "good",
    ariaLabel: "Health severity: Healthy",
    pillClass: "fi-pill-healthy"
  },
  info: {
    label: "Info",
    tone: "muted",
    ariaLabel: "Health severity: Informational",
    pillClass: "fi-pill-info"
  },
  attention: {
    label: "Attention",
    tone: "warn",
    ariaLabel: "Health severity: Attention",
    pillClass: "fi-pill-attention"
  },
  warning: {
    label: "Warning",
    tone: "warn",
    ariaLabel: "Health severity: Warning",
    pillClass: "fi-pill-warning"
  },
  critical: {
    label: "Critical",
    tone: "bad",
    ariaLabel: "Health severity: Critical",
    pillClass: "fi-pill-critical"
  },
  unknown: {
    label: "Unknown",
    tone: "muted",
    ariaLabel: "Health severity: Unknown",
    pillClass: "fi-pill-unknown"
  }
};
function getSeverityMeta(severity) {
  return SEVERITY_META[severity];
}
function SeverityBadge({ severity, className = "" }) {
  const meta = getSeverityMeta(severity);
  return /* @__PURE__ */ jsxs3(
    "span",
    {
      role: "status",
      "aria-label": meta.ariaLabel,
      "data-fi-severity": severity,
      className: `fi-pill ${meta.pillClass} ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsx4(StatusDot2, { tone: meta.tone }),
        /* @__PURE__ */ jsx4("span", { children: meta.label })
      ]
    }
  );
}

// src/design/tokens.ts
var LIGHT_THEME_TOKENS = {
  bgCanvas: "var(--ui-bg-chrome, #f6f6f4)",
  surfacePrimary: "var(--ui-bg-editor, #ffffff)",
  surfaceSecondary: "var(--ui-bg-tertiary, #f1f2f0)",
  surfaceElevated: "var(--ui-bg-elevated, #ffffff)",
  surfaceInteractiveHover: "color-mix(in srgb, var(--ui-bg-editor, #ffffff) 94%, #3584e4 6%)",
  surfaceSelected: "color-mix(in srgb, var(--ui-bg-editor, #ffffff) 90%, #3584e4 10%)",
  borderSubtle: "var(--ui-stroke-tertiary, rgba(24, 24, 27, 0.08))",
  borderDefault: "var(--ui-stroke-secondary, rgba(24, 24, 27, 0.13))",
  borderStrong: "var(--ui-stroke-primary, rgba(24, 24, 27, 0.24))",
  textPrimary: "var(--ui-text-primary, #18181b)",
  textSecondary: "var(--ui-text-secondary, #4b515c)",
  textMuted: "var(--ui-text-tertiary, #6c727f)",
  textSubtle: "var(--ui-text-quaternary, #8b919e)",
  accent: "#3584e4",
  accentSoft: "rgba(53, 132, 228, 0.10)",
  accentBorder: "rgba(53, 132, 228, 0.28)",
  accentText: "#1c64bd",
  healthy: "#26a269",
  healthySoft: "rgba(38, 162, 105, 0.10)",
  healthyBorder: "rgba(38, 162, 105, 0.26)",
  healthyText: "#19754b",
  info: "#3584e4",
  infoSoft: "rgba(53, 132, 228, 0.10)",
  infoBorder: "rgba(53, 132, 228, 0.26)",
  infoText: "#1c64bd",
  attention: "#c58612",
  attentionSoft: "rgba(197, 134, 18, 0.11)",
  attentionBorder: "rgba(197, 134, 18, 0.30)",
  attentionText: "#8f5d06",
  warning: "#d0681e",
  warningSoft: "rgba(208, 104, 30, 0.11)",
  warningBorder: "rgba(208, 104, 30, 0.30)",
  warningText: "#9c470c",
  critical: "#c01c28",
  criticalSoft: "rgba(192, 28, 40, 0.10)",
  criticalBorder: "rgba(192, 28, 40, 0.30)",
  criticalText: "#9a1420",
  unknown: "#6c727f",
  unknownSoft: "rgba(108, 114, 127, 0.10)",
  unknownBorder: "rgba(108, 114, 127, 0.24)",
  unknownText: "#4b515c",
  shadowSm: "0 1px 2px rgba(15, 23, 42, 0.04), 0 0 0 1px rgba(15, 23, 42, 0.02)",
  shadowMd: "0 4px 12px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.04)",
  shadowDrawer: "0 8px 24px rgba(15, 23, 42, 0.09), 0 2px 6px rgba(15, 23, 42, 0.05)",
  focusRing: "0 0 0 2px rgba(53, 132, 228, 0.45)",
  btnPrimaryBg: "rgba(53, 132, 228, 0.11)",
  btnPrimaryFg: "#1b59a8",
  btnPrimaryBorder: "rgba(53, 132, 228, 0.26)",
  btnPrimaryHover: "rgba(53, 132, 228, 0.17)",
  btnPrimaryActive: "rgba(53, 132, 228, 0.23)",
  btnSecondaryBg: "var(--ui-bg-editor, #ffffff)",
  btnSecondaryFg: "var(--ui-text-primary, #18181b)",
  btnSecondaryBorder: "var(--ui-stroke-secondary, rgba(24, 24, 27, 0.14))",
  btnSecondaryHover: "var(--ui-bg-tertiary, #f1f2f0)",
  btnSecondaryActive: "rgba(24, 24, 27, 0.08)",
  btnQuietFg: "var(--ui-text-secondary, #4b515c)",
  btnQuietHover: "rgba(24, 24, 27, 0.055)",
  btnQuietActive: "rgba(24, 24, 27, 0.095)"
};
var DARK_THEME_TOKENS = {
  bgCanvas: "var(--ui-bg-chrome, #14161a)",
  surfacePrimary: "var(--ui-bg-card, #1b1e24)",
  surfaceSecondary: "var(--ui-bg-tertiary, #16181d)",
  surfaceElevated: "var(--ui-bg-elevated, #21252d)",
  surfaceInteractiveHover: "color-mix(in srgb, var(--ui-bg-card, #1b1e24) 90%, #62a0ea 10%)",
  surfaceSelected: "color-mix(in srgb, var(--ui-bg-card, #1b1e24) 86%, #62a0ea 14%)",
  borderSubtle: "var(--ui-stroke-tertiary, rgba(255, 255, 255, 0.07))",
  borderDefault: "var(--ui-stroke-secondary, rgba(255, 255, 255, 0.12))",
  borderStrong: "var(--ui-stroke-primary, rgba(255, 255, 255, 0.22))",
  textPrimary: "var(--ui-text-primary, #f1f3f6)",
  textSecondary: "var(--ui-text-secondary, #adb4c0)",
  textMuted: "var(--ui-text-tertiary, #7f8796)",
  textSubtle: "var(--ui-text-quaternary, #5e6675)",
  accent: "#62a0ea",
  accentSoft: "rgba(98, 160, 234, 0.14)",
  accentBorder: "rgba(98, 160, 234, 0.34)",
  accentText: "#99c1f1",
  healthy: "#57d195",
  healthySoft: "rgba(87, 209, 149, 0.13)",
  healthyBorder: "rgba(87, 209, 149, 0.30)",
  healthyText: "#8ff0be",
  info: "#62a0ea",
  infoSoft: "rgba(98, 160, 234, 0.14)",
  infoBorder: "rgba(98, 160, 234, 0.30)",
  infoText: "#99c1f1",
  attention: "#f0b849",
  attentionSoft: "rgba(240, 184, 73, 0.14)",
  attentionBorder: "rgba(240, 184, 73, 0.32)",
  attentionText: "#f8d27d",
  warning: "#f08b49",
  warningSoft: "rgba(240, 139, 73, 0.15)",
  warningBorder: "rgba(240, 139, 73, 0.34)",
  warningText: "#ffb380",
  critical: "#f26b75",
  criticalSoft: "rgba(242, 107, 117, 0.16)",
  criticalBorder: "rgba(242, 107, 117, 0.38)",
  criticalText: "#ffa3aa",
  unknown: "#8b93a3",
  unknownSoft: "rgba(139, 147, 163, 0.13)",
  unknownBorder: "rgba(139, 147, 163, 0.28)",
  unknownText: "#c0c6d2",
  shadowSm: "0 1px 2px rgba(0, 0, 0, 0.24), inset 0 1px 0 rgba(255, 255, 255, 0.03)",
  shadowMd: "0 6px 18px rgba(0, 0, 0, 0.32), inset 0 1px 0 rgba(255, 255, 255, 0.04)",
  shadowDrawer: "0 12px 32px rgba(0, 0, 0, 0.44), inset 0 1px 0 rgba(255, 255, 255, 0.05)",
  focusRing: "0 0 0 2px rgba(98, 160, 234, 0.55)",
  btnPrimaryBg: "rgba(98, 160, 234, 0.15)",
  btnPrimaryFg: "#a9ccf5",
  btnPrimaryBorder: "rgba(98, 160, 234, 0.30)",
  btnPrimaryHover: "rgba(98, 160, 234, 0.23)",
  btnPrimaryActive: "rgba(98, 160, 234, 0.29)",
  btnSecondaryBg: "rgba(255, 255, 255, 0.04)",
  btnSecondaryFg: "var(--ui-text-primary, #f1f3f6)",
  btnSecondaryBorder: "var(--ui-stroke-secondary, rgba(255, 255, 255, 0.13))",
  btnSecondaryHover: "rgba(255, 255, 255, 0.085)",
  btnSecondaryActive: "rgba(255, 255, 255, 0.13)",
  btnQuietFg: "var(--ui-text-secondary, #adb4c0)",
  btnQuietHover: "rgba(255, 255, 255, 0.065)",
  btnQuietActive: "rgba(255, 255, 255, 0.11)"
};
var LAYOUT_TOKENS = {
  space1: "4px",
  space2: "8px",
  space3: "12px",
  space4: "16px",
  space5: "20px",
  space6: "24px",
  radiusSm: "6px",
  radiusMd: "10px",
  radiusLg: "14px",
  radiusPill: "9999px",
  textXs: "0.75rem",
  textSm: "0.8125rem",
  textBase: "0.875rem",
  textLg: "1.0625rem",
  textXl: "1.25rem",
  iconSm: "14px",
  iconMd: "16px",
  iconLg: "20px",
  controlSm: "28px",
  controlMd: "32px",
  controlLg: "36px",
  durationFast: "120ms",
  durationBase: "180ms",
  ease: "cubic-bezier(0.2, 0, 0, 1)"
};
var SEVERITY_CSS_VARS = {
  healthy: {
    color: "var(--fi-healthy)",
    soft: "var(--fi-healthy-soft)",
    border: "var(--fi-healthy-border)",
    text: "var(--fi-healthy-text)"
  },
  info: {
    color: "var(--fi-info)",
    soft: "var(--fi-info-soft)",
    border: "var(--fi-info-border)",
    text: "var(--fi-info-text)"
  },
  attention: {
    color: "var(--fi-attention)",
    soft: "var(--fi-attention-soft)",
    border: "var(--fi-attention-border)",
    text: "var(--fi-attention-text)"
  },
  warning: {
    color: "var(--fi-warning)",
    soft: "var(--fi-warning-soft)",
    border: "var(--fi-warning-border)",
    text: "var(--fi-warning-text)"
  },
  critical: {
    color: "var(--fi-critical)",
    soft: "var(--fi-critical-soft)",
    border: "var(--fi-critical-border)",
    text: "var(--fi-critical-text)"
  },
  unknown: {
    color: "var(--fi-unknown)",
    soft: "var(--fi-unknown-soft)",
    border: "var(--fi-unknown-border)",
    text: "var(--fi-unknown-text)"
  }
};
function serializeThemeVars(t) {
  return [
    `--fi-bg-canvas: ${t.bgCanvas};`,
    `--fi-surface-primary: ${t.surfacePrimary};`,
    `--fi-surface-secondary: ${t.surfaceSecondary};`,
    `--fi-surface-elevated: ${t.surfaceElevated};`,
    `--fi-surface-hover: ${t.surfaceInteractiveHover};`,
    `--fi-surface-selected: ${t.surfaceSelected};`,
    `--fi-border-subtle: ${t.borderSubtle};`,
    `--fi-border-default: ${t.borderDefault};`,
    `--fi-border-strong: ${t.borderStrong};`,
    `--fi-text-primary: ${t.textPrimary};`,
    `--fi-text-secondary: ${t.textSecondary};`,
    `--fi-text-muted: ${t.textMuted};`,
    `--fi-text-subtle: ${t.textSubtle};`,
    `--fi-accent: ${t.accent};`,
    `--fi-accent-soft: ${t.accentSoft};`,
    `--fi-accent-border: ${t.accentBorder};`,
    `--fi-accent-text: ${t.accentText};`,
    `--fi-healthy: ${t.healthy};`,
    `--fi-healthy-soft: ${t.healthySoft};`,
    `--fi-healthy-border: ${t.healthyBorder};`,
    `--fi-healthy-text: ${t.healthyText};`,
    `--fi-info: ${t.info};`,
    `--fi-info-soft: ${t.infoSoft};`,
    `--fi-info-border: ${t.infoBorder};`,
    `--fi-info-text: ${t.infoText};`,
    `--fi-attention: ${t.attention};`,
    `--fi-attention-soft: ${t.attentionSoft};`,
    `--fi-attention-border: ${t.attentionBorder};`,
    `--fi-attention-text: ${t.attentionText};`,
    `--fi-warning: ${t.warning};`,
    `--fi-warning-soft: ${t.warningSoft};`,
    `--fi-warning-border: ${t.warningBorder};`,
    `--fi-warning-text: ${t.warningText};`,
    `--fi-critical: ${t.critical};`,
    `--fi-critical-soft: ${t.criticalSoft};`,
    `--fi-critical-border: ${t.criticalBorder};`,
    `--fi-critical-text: ${t.criticalText};`,
    `--fi-unknown: ${t.unknown};`,
    `--fi-unknown-soft: ${t.unknownSoft};`,
    `--fi-unknown-border: ${t.unknownBorder};`,
    `--fi-unknown-text: ${t.unknownText};`,
    `--fi-shadow-sm: ${t.shadowSm};`,
    `--fi-shadow-md: ${t.shadowMd};`,
    `--fi-shadow-drawer: ${t.shadowDrawer};`,
    `--fi-focus-ring: ${t.focusRing};`,
    `--fi-btn-primary-bg: ${t.btnPrimaryBg};`,
    `--fi-btn-primary-fg: ${t.btnPrimaryFg};`,
    `--fi-btn-primary-border: ${t.btnPrimaryBorder};`,
    `--fi-btn-primary-hover: ${t.btnPrimaryHover};`,
    `--fi-btn-primary-active: ${t.btnPrimaryActive};`,
    `--fi-btn-secondary-bg: ${t.btnSecondaryBg};`,
    `--fi-btn-secondary-fg: ${t.btnSecondaryFg};`,
    `--fi-btn-secondary-border: ${t.btnSecondaryBorder};`,
    `--fi-btn-secondary-hover: ${t.btnSecondaryHover};`,
    `--fi-btn-secondary-active: ${t.btnSecondaryActive};`,
    `--fi-btn-quiet-fg: ${t.btnQuietFg};`,
    `--fi-btn-quiet-hover: ${t.btnQuietHover};`,
    `--fi-btn-quiet-active: ${t.btnQuietActive};`
  ].join("\n  ");
}
var FI_DESIGN_STYLESHEET = `
.fi-root {
  ${serializeThemeVars(LIGHT_THEME_TOKENS)}
  --fi-space-1: ${LAYOUT_TOKENS.space1};
  --fi-space-2: ${LAYOUT_TOKENS.space2};
  --fi-space-3: ${LAYOUT_TOKENS.space3};
  --fi-space-4: ${LAYOUT_TOKENS.space4};
  --fi-space-5: ${LAYOUT_TOKENS.space5};
  --fi-space-6: ${LAYOUT_TOKENS.space6};
  --fi-radius-sm: ${LAYOUT_TOKENS.radiusSm};
  --fi-radius-md: ${LAYOUT_TOKENS.radiusMd};
  --fi-radius-lg: ${LAYOUT_TOKENS.radiusLg};
  --fi-radius-pill: ${LAYOUT_TOKENS.radiusPill};
  --fi-text-xs: ${LAYOUT_TOKENS.textXs};
  --fi-text-sm: ${LAYOUT_TOKENS.textSm};
  --fi-text-base: ${LAYOUT_TOKENS.textBase};
  --fi-text-lg: ${LAYOUT_TOKENS.textLg};
  --fi-text-xl: ${LAYOUT_TOKENS.textXl};
  --fi-icon-sm: ${LAYOUT_TOKENS.iconSm};
  --fi-icon-md: ${LAYOUT_TOKENS.iconMd};
  --fi-icon-lg: ${LAYOUT_TOKENS.iconLg};
  --fi-control-sm: ${LAYOUT_TOKENS.controlSm};
  --fi-control-md: ${LAYOUT_TOKENS.controlMd};
  --fi-control-lg: ${LAYOUT_TOKENS.controlLg};
  --fi-duration-fast: ${LAYOUT_TOKENS.durationFast};
  --fi-duration-base: ${LAYOUT_TOKENS.durationBase};
  --fi-ease: ${LAYOUT_TOKENS.ease};
  color: var(--fi-text-primary);
  min-width: 0;
  width: 100%;
  -webkit-font-smoothing: antialiased;
}

.dark .fi-root,
:root.dark .fi-root,
.fi-root[data-fi-color-scheme="dark"] {
  ${serializeThemeVars(DARK_THEME_TOKENS)}
}

.fi-root .fi-shell {
  margin: 0 auto;
  width: 100%;
  max-width: 1120px;
  padding: clamp(16px, 2.2vw, 28px);
  display: flex;
  flex-direction: column;
  gap: 18px;
  min-width: 0;
}

.fi-root .fi-card {
  background: var(--fi-surface-primary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-lg);
  box-shadow: var(--fi-shadow-sm);
  min-width: 0;
}

.fi-root .fi-card-inset {
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-md);
  min-width: 0;
}

.fi-root .fi-card-interactive {
  background: var(--fi-surface-primary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-lg);
  box-shadow: var(--fi-shadow-sm);
  min-width: 0;
  cursor: pointer;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    box-shadow var(--fi-duration-fast) var(--fi-ease),
    transform var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-card-interactive:hover {
  background: var(--fi-surface-hover);
  border-color: var(--fi-border-default);
  box-shadow: var(--fi-shadow-md);
}

.fi-root .fi-card-interactive:active {
  transform: translateY(0.5px);
}

.fi-root .fi-card-interactive[aria-pressed="true"] {
  background: var(--fi-surface-selected);
  border-color: var(--fi-accent-border);
  box-shadow: var(--fi-shadow-sm);
}

.fi-root .fi-drawer {
  background: var(--fi-surface-elevated);
  border: 1px solid var(--fi-border-default);
  border-radius: var(--fi-radius-lg);
  box-shadow: var(--fi-shadow-drawer);
  min-width: 0;
}

.fi-root .fi-tabbar {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  padding: 4px;
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-md);
  width: fit-content;
  max-width: 100%;
}

.fi-root .fi-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: var(--fi-control-md);
  padding: 0 12px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--fi-text-secondary);
  font-size: var(--fi-text-xs);
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    box-shadow var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-tab:hover {
  color: var(--fi-text-primary);
  background: var(--fi-surface-hover);
}

.fi-root .fi-tab[aria-selected="true"] {
  background: var(--fi-surface-primary);
  color: var(--fi-text-primary);
  border-color: var(--fi-border-default);
  box-shadow: var(--fi-shadow-sm);
}

.fi-root .fi-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 22px;
  padding: 0 8px;
  border-radius: var(--fi-radius-pill);
  border: 1px solid var(--fi-border-subtle);
  background: var(--fi-surface-secondary);
  color: var(--fi-text-secondary);
  font-size: 11px;
  font-weight: 500;
  line-height: 1;
  white-space: nowrap;
}

.fi-root .fi-pill-healthy { background: var(--fi-healthy-soft); border-color: var(--fi-healthy-border); color: var(--fi-healthy-text); }
.fi-root .fi-pill-info { background: var(--fi-info-soft); border-color: var(--fi-info-border); color: var(--fi-info-text); }
.fi-root .fi-pill-attention { background: var(--fi-attention-soft); border-color: var(--fi-attention-border); color: var(--fi-attention-text); }
.fi-root .fi-pill-warning { background: var(--fi-warning-soft); border-color: var(--fi-warning-border); color: var(--fi-warning-text); }
.fi-root .fi-pill-critical { background: var(--fi-critical-soft); border-color: var(--fi-critical-border); color: var(--fi-critical-text); }
.fi-root .fi-pill-unknown { background: var(--fi-unknown-soft); border-color: var(--fi-unknown-border); color: var(--fi-unknown-text); }
.fi-root .fi-pill-accent { background: var(--fi-accent-soft); border-color: var(--fi-accent-border); color: var(--fi-accent-text); }
.fi-root .fi-pill-dashed { border-style: dashed; }

.fi-root .fi-icon-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  border-radius: 8px;
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
  color: var(--fi-text-secondary);
  flex-shrink: 0;
}

.fi-root .fi-emblem {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--fi-accent-soft);
  border: 1px solid var(--fi-accent-border);
  color: var(--fi-accent);
  flex-shrink: 0;
}

.fi-root .fi-control {
  height: var(--fi-control-md);
  padding: 0 10px;
  border-radius: var(--fi-radius-sm);
  border: 1px solid var(--fi-border-default);
  background: var(--fi-surface-primary);
  color: var(--fi-text-primary);
  font-size: var(--fi-text-xs);
  transition: border-color var(--fi-duration-fast) var(--fi-ease),
    box-shadow var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-control:hover {
  border-color: var(--fi-border-strong);
}

.fi-root .fi-control:focus-visible,
.fi-root button:focus-visible,
.fi-root summary:focus-visible {
  outline: none;
  box-shadow: var(--fi-focus-ring);
}

.fi-root .fi-section-title {
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--fi-text-muted);
}

.fi-root .fi-banner {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  padding: 12px 14px;
  border-radius: var(--fi-radius-md);
  border: 1px solid var(--fi-border-subtle);
  border-left-width: 3px;
  background: var(--fi-surface-secondary);
}

.fi-root .fi-banner-error,
.fi-root .fi-banner-daemon_offline {
  background: var(--fi-critical-soft);
  border-color: var(--fi-critical-border);
  border-left-color: var(--fi-critical);
}

.fi-root .fi-banner-stale {
  background: var(--fi-attention-soft);
  border-color: var(--fi-attention-border);
  border-left-color: var(--fi-attention);
}

.fi-root .fi-banner-permission_limited {
  background: var(--fi-unknown-soft);
  border-color: var(--fi-unknown-border);
  border-left-color: var(--fi-unknown);
}

.fi-root .fi-banner-empty {
  background: var(--fi-surface-secondary);
  border-color: var(--fi-border-subtle);
  border-left-color: var(--fi-border-strong);
}

.fi-root .fi-banner-loading {
  background: var(--fi-accent-soft);
  border-color: var(--fi-accent-border);
  border-left-color: var(--fi-accent);
}

.fi-root .fi-progress-track {
  position: relative;
  height: 7px;
  width: 100%;
  overflow: hidden;
  border-radius: var(--fi-radius-pill);
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
}

.fi-root .fi-progress-fill {
  height: 100%;
  border-radius: var(--fi-radius-pill);
  background: var(--fi-accent);
  transition: width var(--fi-duration-base) var(--fi-ease);
}

.fi-root .fi-row-item {
  display: flex;
  flex-direction: column;
  gap: 6px;
  width: 100%;
  padding: 12px 14px;
  text-align: left;
  background: var(--fi-surface-primary);
  border: 1px solid var(--fi-border-subtle);
  border-left: 3px solid transparent;
  border-radius: var(--fi-radius-md);
  cursor: pointer;
  min-width: 0;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-row-item:hover {
  background: var(--fi-surface-hover);
  border-color: var(--fi-border-default);
}

.fi-root .fi-row-item[aria-pressed="true"] {
  background: var(--fi-surface-selected);
  border-color: var(--fi-accent-border);
  border-left-color: var(--fi-accent);
}

.fi-root .fi-matrix-seg {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 10px;
  border-radius: var(--fi-radius-sm);
  border: 1px solid var(--fi-border-subtle);
  background: var(--fi-surface-secondary);
  text-align: left;
  cursor: pointer;
  min-width: 0;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    transform var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-matrix-seg:hover {
  background: var(--fi-surface-hover);
  border-color: var(--fi-border-strong);
  transform: translateY(-1px);
}

.fi-root .fi-break {
  overflow-wrap: anywhere;
  word-break: break-word;
}

.fi-root .fi-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: var(--fi-control-md);
  padding: 0 12px;
  border-radius: 8px;
  border: 1px solid transparent;
  font-size: var(--fi-text-xs);
  font-weight: 500;
  line-height: 1;
  white-space: nowrap;
  box-shadow: none;
  cursor: pointer;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    color var(--fi-duration-fast) var(--fi-ease),
    transform var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-btn-sm {
  height: var(--fi-control-sm);
  padding: 0 10px;
  border-radius: 7px;
}

.fi-root .fi-btn:disabled {
  opacity: 0.48;
  cursor: not-allowed;
  pointer-events: none;
}

.fi-root .fi-btn:active:not(:disabled) {
  transform: translateY(0.5px);
}

.fi-root .fi-btn-primary {
  background: var(--fi-btn-primary-bg);
  color: var(--fi-btn-primary-fg);
  border-color: var(--fi-btn-primary-border);
}

.fi-root .fi-btn-primary:hover:not(:disabled) {
  background: var(--fi-btn-primary-hover);
  color: var(--fi-btn-primary-fg);
}

.fi-root .fi-btn-primary:active:not(:disabled) {
  background: var(--fi-btn-primary-active);
}

.fi-root .fi-btn-secondary {
  background: var(--fi-btn-secondary-bg);
  color: var(--fi-btn-secondary-fg);
  border-color: var(--fi-btn-secondary-border);
}

.fi-root .fi-btn-secondary:hover:not(:disabled) {
  background: var(--fi-btn-secondary-hover);
  color: var(--fi-btn-secondary-fg);
  border-color: var(--fi-border-strong);
}

.fi-root .fi-btn-secondary:active:not(:disabled) {
  background: var(--fi-btn-secondary-active);
}

.fi-root .fi-btn-quiet {
  background: transparent;
  color: var(--fi-btn-quiet-fg);
  border-color: transparent;
}

.fi-root .fi-btn-quiet:hover:not(:disabled) {
  background: var(--fi-btn-quiet-hover);
  color: var(--fi-text-primary);
}

.fi-root .fi-btn-quiet:active:not(:disabled) {
  background: var(--fi-btn-quiet-active);
}

.fi-root .fi-btn-alert {
  background: var(--fi-critical-soft);
  color: var(--fi-critical-text);
  border-color: var(--fi-critical-border);
}

.fi-root .fi-btn-alert:hover:not(:disabled) {
  background: color-mix(in srgb, var(--fi-critical) 20%, transparent);
  color: var(--fi-critical-text);
}

.fi-root .fi-btn:focus-visible {
  outline: none;
  box-shadow: var(--fi-focus-ring);
}

@media (prefers-reduced-motion: reduce) {
  .fi-root *,
  .fi-root *::before,
  .fi-root *::after {
    transition-duration: 0.01ms !important;
    animation-duration: 0.01ms !important;
  }
}
`;

// src/design/StyleSheet.tsx
import { jsx as jsx5 } from "react/jsx-runtime";
function StyleSheet() {
  return /* @__PURE__ */ jsx5("style", { "data-fi-design-system": "m1d5", children: FI_DESIGN_STYLESHEET });
}

// src/views/CollectorsView.tsx
import { Badge as Badge2 } from "@hermes/plugin-sdk";
import { useMemo as useMemo2, useState } from "react";

// src/components/CollectorCard.tsx
import { StatusDot as StatusDot4 } from "@hermes/plugin-sdk";

// src/components/AvailabilityBadge.tsx
import { StatusDot as StatusDot3 } from "@hermes/plugin-sdk";
import { jsx as jsx6, jsxs as jsxs4 } from "react/jsx-runtime";
var AVAILABILITY_META = {
  available: {
    label: "Available",
    tone: "good",
    description: "Telemetry source is accessible and reporting data.",
    pillClass: "fi-pill-healthy"
  },
  degraded: {
    label: "Degraded",
    tone: "warn",
    description: "Partial telemetry available; some optional sources are unavailable.",
    pillClass: "fi-pill-attention"
  },
  unavailable: {
    label: "Unavailable",
    tone: "bad",
    description: "Telemetry source could not be read.",
    pillClass: "fi-pill-critical"
  },
  permission_limited: {
    label: "Permission-Limited",
    tone: "muted",
    description: "Restricted under unprivileged execution; unavailable counts are never zero.",
    pillClass: "fi-pill-unknown fi-pill-dashed"
  },
  not_detected: {
    label: "Not Detected",
    tone: "muted",
    description: "Hardware or feature is not present on this machine.",
    pillClass: "fi-pill-unknown fi-pill-dashed"
  },
  unsupported: {
    label: "Unsupported",
    tone: "muted",
    description: "Interface is not supported on this platform.",
    pillClass: "fi-pill-unknown fi-pill-dashed"
  },
  dependency_missing: {
    label: "Dependency Missing",
    tone: "warn",
    description: "Optional host library or service is not installed.",
    pillClass: "fi-pill-attention fi-pill-dashed"
  },
  temporarily_unavailable: {
    label: "Temporarily Unavailable",
    tone: "warn",
    description: "Host service did not respond in time or is currently offline.",
    pillClass: "fi-pill-warning"
  },
  disabled_by_policy: {
    label: "Disabled by Policy",
    tone: "muted",
    description: "Intentionally disabled by security policy.",
    pillClass: "fi-pill-info fi-pill-dashed"
  },
  unknown: {
    label: "Unknown",
    tone: "muted",
    description: "Availability has not been determined yet.",
    pillClass: "fi-pill-unknown fi-pill-dashed"
  }
};
function getAvailabilityMeta(state) {
  return AVAILABILITY_META[state];
}
function AvailabilityBadge({ availability, reason, className = "" }) {
  const meta = getAvailabilityMeta(availability);
  return /* @__PURE__ */ jsxs4(
    "span",
    {
      title: reason ?? meta.description,
      "aria-label": `Availability: ${meta.label}`,
      "data-fi-availability": availability,
      className: `fi-pill ${meta.pillClass} ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsx6(StatusDot3, { tone: meta.tone }),
        /* @__PURE__ */ jsx6("span", { children: meta.label })
      ]
    }
  );
}

// src/components/formatters.ts
var DOMAIN_META = {
  hardware: {
    id: "hardware",
    label: "Hardware",
    glyph: "\u2B21",
    subtitle: "Processor scaling, thermal sensors, cooling fan, and graphics presence",
    cadenceLabel: "15s tier"
  },
  power: {
    id: "power",
    label: "Power",
    glyph: "\u26A1",
    subtitle: "Battery charge, health wear, charge thresholds, and read-only power profile",
    cadenceLabel: "30s tier"
  },
  storage: {
    id: "storage",
    label: "Storage",
    glyph: "\u25EB",
    subtitle: "Filesystem capacity, UDisks2 NVMe SMART health, and snapshot visibility",
    cadenceLabel: "300s tier"
  },
  network: {
    id: "network",
    label: "Network",
    glyph: "\u25C8",
    subtitle: "Connectivity, DNS resolver, FirewallD posture, and listening socket exposure",
    cadenceLabel: "60s tier"
  },
  security: {
    id: "security",
    label: "Security",
    glyph: "\u26E8",
    subtitle: "SELinux enforcement, audit/journal boundaries, and kernel security posture",
    cadenceLabel: "60s tier"
  },
  services: {
    id: "services",
    label: "Services",
    glyph: "\u2699",
    subtitle: "System and current-user systemd managers, failed units, and attribution limits",
    cadenceLabel: "30s tier"
  }
};
var SENSITIVE_KEY_RE = /(?:password|secret|token|psk|api_?key|credential|private_?key|authorization|cookie|passphrase)/i;
function asObj(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : null;
}
function asNum(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}
function asStr(v) {
  return typeof v === "string" && v.length > 0 ? v : null;
}
function asBoolVal(v) {
  return typeof v === "boolean" ? v : null;
}
function asArr(v) {
  return Array.isArray(v) ? v : [];
}
function asStrList(v) {
  return Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
}
function formatBytes(bytes) {
  if (bytes === null || bytes === void 0 || !Number.isFinite(bytes) || bytes < 0) {
    return "Unavailable";
  }
  const gib = 1024 ** 3;
  const tib = 1024 ** 4;
  const mib = 1024 ** 2;
  if (bytes >= tib) return `${(bytes / tib).toFixed(2)} TiB`;
  if (bytes >= gib) return `${(bytes / gib).toFixed(1)} GiB`;
  if (bytes >= mib) return `${(bytes / mib).toFixed(1)} MiB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KiB`;
  return `${Math.round(bytes)} B`;
}
function formatUptime(seconds) {
  if (seconds === null || seconds === void 0 || !Number.isFinite(seconds) || seconds < 0) {
    return "Unavailable";
  }
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor(seconds % 86400 / 3600);
  const mins = Math.floor(seconds % 3600 / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}
function formatTempC(val) {
  const num = asNum(val);
  return num === null ? "Unavailable" : `${num.toFixed(1)} \xB0C`;
}
function formatPercent(val, digits = 1) {
  const num = asNum(val);
  return num === null ? "Unavailable" : `${num.toFixed(digits)}%`;
}
function formatMhz(val) {
  const num = asNum(val);
  if (num === null) return "Unavailable";
  if (num >= 1e3) return `${(num / 1e3).toFixed(2)} GHz`;
  return `${Math.round(num)} MHz`;
}
function formatFeatureName(feature) {
  if (feature.startsWith("mount_usage:")) {
    return `Mount ${feature.slice("mount_usage:".length)}`;
  }
  if (feature.startsWith("nvme_smart:")) {
    return `NVMe SMART \xB7 ${feature.slice("nvme_smart:".length)}`;
  }
  if (feature.startsWith("listener:")) {
    return `Listener ${feature.slice("listener:".length)}`;
  }
  if (feature.startsWith("systemd_manager:")) {
    const scope = feature.slice("systemd_manager:".length);
    return scope === "system" ? "System Manager (systemd --system)" : "User Manager (systemd --user)";
  }
  if (feature.startsWith("systemd_failed_unit:")) {
    return `Failed Unit \xB7 ${feature.slice("systemd_failed_unit:".length)}`;
  }
  return feature.replaceAll("_", " ").replaceAll(":", " \xB7 ").replace(/\b\w/g, (c) => c.toUpperCase());
}
function redactSensitiveEntries(obj) {
  const pairs = [];
  for (const [key, val] of Object.entries(obj)) {
    if (SENSITIVE_KEY_RE.test(key)) {
      pairs.push([key, "[redacted]"]);
      continue;
    }
    if (val === null || val === void 0) {
      pairs.push([key, "Unavailable"]);
    } else if (typeof val === "boolean") {
      pairs.push([key, val ? "Yes" : "No"]);
    } else if (typeof val === "number") {
      pairs.push([key, Number.isFinite(val) ? String(val) : "Unavailable"]);
    } else if (typeof val === "string") {
      pairs.push([key, val]);
    } else if (Array.isArray(val)) {
      pairs.push([key, val.length === 0 ? "None" : `${val.length} item(s)`]);
    } else {
      pairs.push([key, "Structured record"]);
    }
  }
  return pairs;
}
function summarizeObservationValue(obs) {
  if (obs.availability === "permission_limited") {
    return "Permission-limited (unavailable)";
  }
  if (obs.availability === "not_detected") {
    return "Not detected";
  }
  if (obs.availability === "disabled_by_policy") {
    return "Disabled by policy";
  }
  if (obs.availability !== "available" && obs.value === null) {
    return `Unavailable (${obs.availability})`;
  }
  if (obs.value === null || obs.value === void 0) {
    return "Unavailable";
  }
  if (typeof obs.value === "number") {
    if (obs.unit === "celsius") return formatTempC(obs.value);
    if (obs.unit === "percent") return formatPercent(obs.value);
    return obs.unit ? `${obs.value} ${obs.unit}` : String(obs.value);
  }
  if (typeof obs.value === "boolean") {
    return obs.value ? "Yes" : "No";
  }
  if (typeof obs.value === "string") {
    return obs.value;
  }
  if (Array.isArray(obs.value)) {
    return `${obs.value.length} item(s)`;
  }
  const obj = asObj(obs.value);
  if (!obj) return "Unavailable";
  const entries = redactSensitiveEntries(obj).slice(0, 4);
  return entries.map(([k, v]) => `${k}: ${v}`).join(" \xB7 ");
}
function findObservation(observations, feature) {
  return observations.find((o) => o.feature === feature);
}
function filterObservationsByPrefix(observations, prefix) {
  return observations.filter((o) => o.feature.startsWith(prefix));
}
function formatTimestampShort(iso) {
  if (!iso) return "Unavailable";
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return iso;
  return new Date(parsed).toISOString().replace("T", " ").slice(0, 19) + "Z";
}
function formatDurationMs(ms) {
  if (ms === null || ms === void 0 || !Number.isFinite(ms) || ms < 0) {
    return "Unavailable";
  }
  if (ms >= 1e3) return `${(ms / 1e3).toFixed(2)} s`;
  return `${ms.toFixed(1)} ms`;
}
function formatIntervalSeconds(seconds) {
  if (seconds === null || seconds === void 0 || !Number.isFinite(seconds) || seconds <= 0) {
    return "Unavailable";
  }
  if (seconds >= 60 && seconds % 60 === 0) {
    return `${seconds / 60}m (${seconds}s)`;
  }
  return `${Math.round(seconds)}s`;
}
function deriveFreshnessPresentation(freshness) {
  if (!freshness) {
    return {
      state: "unknown",
      label: "Unknown",
      tone: "muted",
      uiDerived: false,
      detail: "No freshness metadata reported by backend."
    };
  }
  if (freshness.last_success_at === null && freshness.collected_at === null) {
    return {
      state: "unavailable",
      label: "Unavailable",
      tone: "muted",
      uiDerived: false,
      detail: "No successful collection recorded yet."
    };
  }
  if (freshness.stale) {
    return {
      state: "stale",
      label: "Stale",
      tone: "warn",
      uiDerived: false,
      detail: `Exceeded backend staleness threshold (${formatIntervalSeconds(freshness.stale_after_seconds)}).`
    };
  }
  if (freshness.age_seconds !== null && freshness.interval_seconds > 0 && freshness.age_seconds >= freshness.interval_seconds) {
    return {
      state: "aging",
      label: "Aging (UI)",
      tone: "warn",
      uiDerived: true,
      detail: `UI presentation: age (${Math.round(freshness.age_seconds)}s) exceeds expected cadence (${formatIntervalSeconds(freshness.interval_seconds)}) but remains below backend stale threshold (${formatIntervalSeconds(freshness.stale_after_seconds)}).`
    };
  }
  return {
    state: "fresh",
    label: "Fresh",
    tone: "good",
    uiDerived: false,
    detail: `Within expected cadence (${formatIntervalSeconds(freshness.interval_seconds)}).`
  };
}
function sanitizeStructuredValue(value, depth = 0) {
  if (depth > 6) return "[truncated]";
  if (value === null || value === void 0) return value;
  if (typeof value === "string") {
    return value.length > 512 ? `${value.slice(0, 512)}\u2026` : value;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.slice(0, 100).map((item) => sanitizeStructuredValue(item, depth + 1));
  }
  const obj = asObj(value);
  if (!obj) return String(value);
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (SENSITIVE_KEY_RE.test(k)) {
      out[k] = "[redacted]";
    } else {
      out[k] = sanitizeStructuredValue(v, depth + 1);
    }
  }
  return out;
}
function sanitizeErrorMessage(message) {
  if (!message) return null;
  const firstLine = message.split(/\r?\n/).map((line) => line.trim()).find((line) => line.length > 0 && !line.startsWith("Traceback") && !line.startsWith('File "') && !line.startsWith("at "));
  const cleaned = (firstLine ?? message.split(/\r?\n/, 1)[0] ?? "").trim();
  if (!cleaned) return "Error details redacted";
  const redacted = cleaned.replace(
    /\b(?:token|password|secret|psk|api_?key)\s*[:=]\s*\S+/gi,
    "[redacted]"
  );
  return redacted.length > 220 ? `${redacted.slice(0, 220)}\u2026` : redacted;
}
function collectorToDomain(collector) {
  if (collector === "hardware" || collector === "power" || collector === "storage" || collector === "network" || collector === "security" || collector === "services") {
    return collector;
  }
  return null;
}
function formatCollectorLabel(collector) {
  const dom = collectorToDomain(collector);
  if (dom) return `${DOMAIN_META[dom].label} Collector`;
  switch (collector) {
    case "host_metrics":
      return "Host Metrics Probe";
    case "systemd_probe":
      return "Systemd Probe";
    case "journal_probe":
      return "Journal Scope Probe";
    default:
      return formatFeatureName(collector);
  }
}

// src/components/FreshnessScale.tsx
import { jsx as jsx7, jsxs as jsxs5 } from "react/jsx-runtime";
function FreshnessScale({ freshness }) {
  const presentation = deriveFreshnessPresentation(freshness);
  if (!freshness || freshness.age_seconds === null || freshness.stale_after_seconds <= 0) {
    return /* @__PURE__ */ jsx7("div", { className: "flex flex-col gap-1", "aria-label": `Freshness scale: ${presentation.label}`, children: /* @__PURE__ */ jsx7(
      "div",
      {
        className: "h-1.5 w-full rounded-full",
        style: {
          background: "var(--fi-surface-secondary)",
          border: "1px dashed var(--fi-border-default)"
        }
      }
    ) });
  }
  const ratio = Math.min(100, Math.max(4, freshness.age_seconds / freshness.stale_after_seconds * 100));
  const cadenceMark = Math.min(
    96,
    Math.max(4, freshness.interval_seconds / freshness.stale_after_seconds * 100)
  );
  const fillColor = presentation.state === "stale" ? "var(--fi-warning)" : presentation.state === "aging" ? "var(--fi-attention)" : "var(--fi-healthy)";
  return /* @__PURE__ */ jsx7(
    "div",
    {
      className: "flex flex-col gap-1",
      title: presentation.detail,
      "aria-label": `Freshness scale: ${presentation.label}`,
      children: /* @__PURE__ */ jsxs5(
        "div",
        {
          className: "relative h-1.5 w-full overflow-hidden rounded-full",
          style: {
            background: "var(--fi-surface-secondary)",
            border: "1px solid var(--fi-border-subtle)"
          },
          children: [
            /* @__PURE__ */ jsx7(
              "div",
              {
                className: "h-full rounded-full",
                style: { width: `${ratio}%`, background: fillColor }
              }
            ),
            /* @__PURE__ */ jsx7(
              "div",
              {
                "aria-hidden": "true",
                title: `Expected cadence: ${formatIntervalSeconds(freshness.interval_seconds)}`,
                className: "absolute inset-y-0",
                style: {
                  left: `${cadenceMark}%`,
                  width: "1.5px",
                  background: "var(--fi-text-muted)",
                  opacity: 0.7
                }
              }
            )
          ]
        }
      )
    }
  );
}

// src/components/CollectorCard.tsx
import { jsx as jsx8, jsxs as jsxs6 } from "react/jsx-runtime";
function CollectorCard({ item, selected, onSelect }) {
  const { collector, capability, freshness } = item;
  const domain = collectorToDomain(collector);
  const fresh = deriveFreshnessPresentation(freshness);
  const sanitizedError = sanitizeErrorMessage(freshness?.last_error);
  const ageText = freshness?.age_seconds !== null && freshness?.age_seconds !== void 0 ? formatAgeSeconds(freshness.age_seconds) : null;
  return /* @__PURE__ */ jsxs6(
    "button",
    {
      type: "button",
      "aria-pressed": selected,
      onClick: () => onSelect(collector),
      className: "fi-card-interactive flex w-full flex-col gap-3 p-4 text-left",
      children: [
        /* @__PURE__ */ jsxs6("div", { className: "flex flex-wrap items-start justify-between gap-2", children: [
          /* @__PURE__ */ jsxs6("div", { className: "flex items-start gap-2.5", children: [
            /* @__PURE__ */ jsx8("span", { className: "fi-icon-badge", children: domain ? /* @__PURE__ */ jsx8(DomainIcon, { domain, size: 15 }) : /* @__PURE__ */ jsx8(UiIcon, { name: "activity", size: 15 }) }),
            /* @__PURE__ */ jsxs6("div", { className: "flex flex-col gap-0.5", children: [
              /* @__PURE__ */ jsxs6("div", { className: "flex flex-wrap items-center gap-2", children: [
                /* @__PURE__ */ jsx8("span", { className: "text-xs font-semibold text-(--fi-text-primary)", children: formatCollectorLabel(collector) }),
                /* @__PURE__ */ jsx8("span", { className: "fi-pill", children: domain ? DOMAIN_META[domain].label : "Host Probe" })
              ] }),
              /* @__PURE__ */ jsx8("span", { className: "font-mono text-[11px] text-(--fi-text-muted)", children: collector })
            ] })
          ] }),
          /* @__PURE__ */ jsxs6("div", { className: "flex flex-wrap items-center gap-2", children: [
            /* @__PURE__ */ jsx8(AvailabilityBadge, { availability: capability.status, reason: capability.reason }),
            /* @__PURE__ */ jsxs6(
              "span",
              {
                title: fresh.detail,
                "aria-label": `Freshness: ${fresh.label}`,
                className: "fi-pill tabular-nums",
                children: [
                  /* @__PURE__ */ jsx8(StatusDot4, { tone: fresh.tone }),
                  /* @__PURE__ */ jsx8("span", { children: ageText ? `${fresh.label} \xB7 ${ageText}` : fresh.label })
                ]
              }
            )
          ] })
        ] }),
        /* @__PURE__ */ jsx8(FreshnessScale, { freshness }),
        /* @__PURE__ */ jsxs6("div", { className: "grid grid-cols-2 gap-2 text-xs text-(--fi-text-secondary) sm:grid-cols-4", children: [
          /* @__PURE__ */ jsxs6("span", { children: [
            "Cadence: ",
            formatIntervalSeconds(freshness?.interval_seconds)
          ] }),
          /* @__PURE__ */ jsxs6("span", { children: [
            "Duration: ",
            formatDurationMs(freshness?.last_duration_ms)
          ] }),
          /* @__PURE__ */ jsxs6("span", { className: "tabular-nums", children: [
            "Failures: ",
            freshness ? freshness.consecutive_failures : "Unavailable"
          ] }),
          /* @__PURE__ */ jsxs6("span", { className: "tabular-nums", children: [
            "Features: ",
            capability.available_features.length,
            " avail",
            capability.unavailable_features.length > 0 ? ` \xB7 ${capability.unavailable_features.length} limited` : ""
          ] })
        ] }),
        /* @__PURE__ */ jsxs6("div", { className: "flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-(--fi-text-muted)", children: [
          /* @__PURE__ */ jsxs6("span", { children: [
            "Last success: ",
            formatTimestampShort(freshness?.last_success_at)
          ] }),
          /* @__PURE__ */ jsxs6("span", { children: [
            "Last check: ",
            formatTimestampShort(freshness?.collected_at ?? capability.last_checked_at)
          ] })
        ] }),
        sanitizedError ? /* @__PURE__ */ jsxs6(
          "div",
          {
            className: "fi-break rounded-md px-2.5 py-1.5 font-mono text-[11px]",
            style: {
              background: "var(--fi-critical-soft)",
              border: "1px solid var(--fi-critical-border)",
              color: "var(--fi-critical-text)"
            },
            children: [
              "Last error: ",
              sanitizedError
            ]
          }
        ) : null
      ]
    }
  );
}

// src/components/CollectorDetail.tsx
import { Badge, StatusDot as StatusDot5 } from "@hermes/plugin-sdk";

// src/components/DetailDrawer.tsx
import { jsx as jsx9, jsxs as jsxs7 } from "react/jsx-runtime";
function DetailDrawer({ title, subtitle, badges, onClose, children }) {
  return /* @__PURE__ */ jsxs7(
    "aside",
    {
      role: "region",
      "aria-label": `Details: ${title}`,
      onKeyDown: (e) => {
        if (e.key === "Escape") {
          onClose();
        }
      },
      className: "fi-drawer flex flex-col gap-3.5 p-4",
      children: [
        /* @__PURE__ */ jsxs7(
          "div",
          {
            className: "flex flex-wrap items-start justify-between gap-2 pb-3",
            style: { borderBottom: "1px solid var(--fi-border-subtle)" },
            children: [
              /* @__PURE__ */ jsxs7("div", { className: "flex min-w-0 flex-col gap-1.5", children: [
                /* @__PURE__ */ jsxs7("div", { className: "flex flex-wrap items-center gap-2", children: [
                  /* @__PURE__ */ jsx9("h3", { className: "fi-break text-sm font-semibold text-(--fi-text-primary)", children: title }),
                  badges
                ] }),
                subtitle ? /* @__PURE__ */ jsx9("span", { className: "fi-break font-mono text-[11px] text-(--fi-text-muted)", children: subtitle }) : null
              ] }),
              /* @__PURE__ */ jsxs7(ActionButton, { intent: "quiet", size: "sm", onClick: onClose, children: [
                /* @__PURE__ */ jsx9(UiIcon, { name: "close", size: 12 }),
                /* @__PURE__ */ jsx9("span", { children: "Close" })
              ] })
            ]
          }
        ),
        /* @__PURE__ */ jsx9("div", { className: "flex min-w-0 flex-col gap-3", children })
      ]
    }
  );
}

// src/components/MetricCard.tsx
import { jsx as jsx10, jsxs as jsxs8 } from "react/jsx-runtime";
function MetricCard({ label, value, subtext, badge, mono = false }) {
  return /* @__PURE__ */ jsxs8("div", { className: "fi-card-inset flex flex-col gap-1.5 p-3", children: [
    /* @__PURE__ */ jsxs8("div", { className: "flex items-center justify-between gap-2", children: [
      /* @__PURE__ */ jsx10("span", { className: "text-[11px] font-medium tracking-wide text-(--fi-text-muted)", children: label }),
      badge
    ] }),
    /* @__PURE__ */ jsx10(
      "span",
      {
        className: `fi-break text-sm font-semibold tabular-nums text-(--fi-text-primary) ${mono ? "font-mono text-xs" : ""}`.trim(),
        children: value
      }
    ),
    subtext ? /* @__PURE__ */ jsx10("span", { className: "fi-break text-xs leading-snug text-(--fi-text-secondary)", children: subtext }) : null
  ] });
}

// src/components/CollectorDetail.tsx
import { Fragment, jsx as jsx11, jsxs as jsxs9 } from "react/jsx-runtime";
function CollectorDetail({
  item,
  associatedObservations,
  onClose,
  onOpenDomain,
  onOpenObservation
}) {
  const { collector, capability, freshness } = item;
  const domain = collectorToDomain(collector);
  const fresh = deriveFreshnessPresentation(freshness);
  const sanitizedError = sanitizeErrorMessage(freshness?.last_error);
  return /* @__PURE__ */ jsxs9(
    DetailDrawer,
    {
      title: formatCollectorLabel(collector),
      subtitle: `Capability ID: ${collector}`,
      badges: /* @__PURE__ */ jsxs9(Fragment, { children: [
        /* @__PURE__ */ jsx11(Badge, { variant: "default", children: domain ? `${DOMAIN_META[domain].glyph} ${DOMAIN_META[domain].label}` : "Host Probe" }),
        /* @__PURE__ */ jsx11(AvailabilityBadge, { availability: capability.status, reason: capability.reason }),
        /* @__PURE__ */ jsxs9(
          "span",
          {
            title: fresh.detail,
            className: "inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs text-(--ui-text-secondary)",
            children: [
              /* @__PURE__ */ jsx11(StatusDot5, { tone: fresh.tone }),
              /* @__PURE__ */ jsx11("span", { children: fresh.label })
            ]
          }
        )
      ] }),
      onClose,
      children: [
        /* @__PURE__ */ jsx11(FreshnessScale, { freshness }),
        /* @__PURE__ */ jsxs9("div", { className: "grid grid-cols-2 gap-2.5 sm:grid-cols-4", children: [
          /* @__PURE__ */ jsx11(MetricCard, { label: "Capability Status", value: capability.status, mono: true }),
          /* @__PURE__ */ jsx11(
            MetricCard,
            {
              label: "Freshness State",
              value: fresh.label,
              subtext: fresh.uiDerived ? "Derived from cadence (UI)" : "Backend status"
            }
          ),
          /* @__PURE__ */ jsx11(
            MetricCard,
            {
              label: "Collection Cadence",
              value: formatIntervalSeconds(freshness?.interval_seconds)
            }
          ),
          /* @__PURE__ */ jsx11(
            MetricCard,
            {
              label: "Last Duration",
              value: formatDurationMs(freshness?.last_duration_ms)
            }
          )
        ] }),
        /* @__PURE__ */ jsxs9("div", { className: "grid grid-cols-1 gap-2 rounded-lg border border-(--ui-border) p-3 text-xs sm:grid-cols-2", children: [
          /* @__PURE__ */ jsxs9("div", { className: "flex flex-col gap-1", children: [
            /* @__PURE__ */ jsx11("span", { className: "text-(--ui-text-tertiary)", children: "Freshness & Timestamps" }),
            /* @__PURE__ */ jsxs9("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Last success: ",
              formatTimestampShort(freshness?.last_success_at)
            ] }),
            /* @__PURE__ */ jsxs9("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Last attempt: ",
              formatTimestampShort(freshness?.collected_at ?? capability.last_checked_at)
            ] }),
            /* @__PURE__ */ jsxs9("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Age: ",
              formatAgeSeconds(freshness?.age_seconds),
              " \xB7 Stale after:",
              " ",
              formatIntervalSeconds(freshness?.stale_after_seconds)
            ] })
          ] }),
          /* @__PURE__ */ jsxs9("div", { className: "flex flex-col gap-1", children: [
            /* @__PURE__ */ jsx11("span", { className: "text-(--ui-text-tertiary)", children: "Reliability & Boundaries" }),
            /* @__PURE__ */ jsxs9("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Consecutive failures: ",
              freshness ? freshness.consecutive_failures : "Unavailable"
            ] }),
            /* @__PURE__ */ jsxs9("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Capability checked: ",
              formatTimestampShort(capability.last_checked_at)
            ] }),
            capability.reason ? /* @__PURE__ */ jsxs9("span", { className: "text-(--ui-text-secondary)", children: [
              "Note: ",
              capability.reason
            ] }) : null,
            domain ? /* @__PURE__ */ jsx11("div", { className: "pt-1", children: /* @__PURE__ */ jsxs9(ActionButton, { intent: "secondary", size: "sm", onClick: () => onOpenDomain(domain), children: [
              "Open ",
              DOMAIN_META[domain].label,
              " Domain"
            ] }) }) : null
          ] })
        ] }),
        sanitizedError ? /* @__PURE__ */ jsxs9("div", { className: "flex flex-col gap-1 rounded-lg border border-(--ui-border) p-3 text-xs", children: [
          /* @__PURE__ */ jsx11("span", { className: "font-medium text-(--ui-text-primary)", children: "Last Reported Error" }),
          /* @__PURE__ */ jsx11("span", { className: "font-mono text-(--ui-text-secondary)", children: sanitizedError })
        ] }) : null,
        /* @__PURE__ */ jsxs9("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2", children: [
          /* @__PURE__ */ jsxs9("div", { className: "flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3 text-xs", children: [
            /* @__PURE__ */ jsxs9("span", { className: "font-medium text-(--ui-text-primary)", children: [
              "Available Features (",
              capability.available_features.length,
              ")"
            ] }),
            capability.available_features.length === 0 ? /* @__PURE__ */ jsx11("span", { className: "text-(--ui-text-tertiary)", children: "None reported." }) : /* @__PURE__ */ jsx11("div", { className: "flex flex-wrap gap-1.5", children: capability.available_features.map((f) => /* @__PURE__ */ jsx11(Badge, { variant: "default", children: f }, f)) })
          ] }),
          /* @__PURE__ */ jsxs9("div", { className: "flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3 text-xs", children: [
            /* @__PURE__ */ jsxs9("span", { className: "font-medium text-(--ui-text-primary)", children: [
              "Unavailable / Permission-Limited (",
              capability.unavailable_features.length,
              ")"
            ] }),
            capability.unavailable_features.length === 0 ? /* @__PURE__ */ jsx11("span", { className: "text-(--ui-text-tertiary)", children: "No feature limitations reported." }) : /* @__PURE__ */ jsx11("div", { className: "flex flex-wrap gap-1.5", children: capability.unavailable_features.map((f) => /* @__PURE__ */ jsx11(Badge, { variant: "default", children: f }, f)) }),
            capability.missing_permissions.length > 0 ? /* @__PURE__ */ jsxs9("span", { className: "font-mono text-(--ui-text-tertiary)", children: [
              "Missing permissions: ",
              capability.missing_permissions.join(", ")
            ] }) : null
          ] })
        ] }),
        associatedObservations.length > 0 ? /* @__PURE__ */ jsxs9("div", { className: "flex flex-col gap-1.5", children: [
          /* @__PURE__ */ jsxs9("span", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: [
            "Associated Observations (",
            associatedObservations.length,
            ")"
          ] }),
          /* @__PURE__ */ jsx11("div", { className: "flex flex-col gap-1.5", children: associatedObservations.slice(0, 8).map((obs) => /* @__PURE__ */ jsxs9(
            "button",
            {
              type: "button",
              onClick: () => onOpenObservation(obs.observation_id, obs.domain),
              className: "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-(--ui-border) p-2.5 text-left text-xs transition-colors hover:border-(--ui-text-primary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)",
              children: [
                /* @__PURE__ */ jsx11("span", { className: "font-medium text-(--ui-text-primary)", children: formatFeatureName(obs.feature) }),
                /* @__PURE__ */ jsx11("span", { className: "text-(--ui-text-secondary)", children: summarizeObservationValue(obs) })
              ]
            },
            obs.observation_id
          )) })
        ] }) : null,
        /* @__PURE__ */ jsx11("p", { className: "text-xs text-(--ui-text-tertiary)", children: "Read-only collector inspection: scheduling is controlled exclusively by fi-daemon. Direct collector execution, restarts, and reconfiguration are disabled." })
      ]
    }
  );
}

// src/components/FilterBar.tsx
import { jsx as jsx12, jsxs as jsxs10 } from "react/jsx-runtime";
function FilterBar({
  ariaLabel,
  selects,
  searchValue,
  searchPlaceholder = "Search...",
  onSearchChange,
  hasActiveFilters = false,
  onReset,
  trailing
}) {
  return /* @__PURE__ */ jsxs10(
    "div",
    {
      role: "search",
      "aria-label": ariaLabel,
      className: "fi-card-inset flex flex-wrap items-end gap-3 p-3",
      children: [
        selects.map((sel) => /* @__PURE__ */ jsxs10("label", { htmlFor: sel.id, className: "flex flex-col gap-1 text-xs", children: [
          /* @__PURE__ */ jsx12("span", { className: "text-[11px] font-medium text-(--fi-text-muted)", children: sel.label }),
          /* @__PURE__ */ jsx12(
            "select",
            {
              id: sel.id,
              value: sel.value,
              onChange: (e) => sel.onChange(e.target.value),
              className: "fi-control",
              children: sel.options.map((opt) => /* @__PURE__ */ jsx12("option", { value: opt.value, children: opt.label }, opt.value))
            }
          )
        ] }, sel.id)),
        onSearchChange !== void 0 ? /* @__PURE__ */ jsxs10(
          "label",
          {
            htmlFor: `${ariaLabel}-search`,
            className: "flex min-w-[180px] flex-1 flex-col gap-1 text-xs",
            children: [
              /* @__PURE__ */ jsx12("span", { className: "text-[11px] font-medium text-(--fi-text-muted)", children: "Search" }),
              /* @__PURE__ */ jsx12(
                "input",
                {
                  id: `${ariaLabel}-search`,
                  type: "search",
                  value: searchValue ?? "",
                  placeholder: searchPlaceholder,
                  onChange: (e) => onSearchChange(e.target.value),
                  className: "fi-control w-full"
                }
              )
            ]
          }
        ) : null,
        hasActiveFilters && onReset ? /* @__PURE__ */ jsx12(ActionButton, { intent: "quiet", onClick: onReset, children: "Reset Filters" }) : null,
        trailing
      ]
    }
  );
}

// src/components/StateBanner.tsx
import { StatusDot as StatusDot6 } from "@hermes/plugin-sdk";
import { jsx as jsx13, jsxs as jsxs11 } from "react/jsx-runtime";
var BANNER_META = {
  loading: {
    tone: "muted",
    role: "status",
    defaultTitle: "Loading Fedora Intelligence telemetry..."
  },
  error: {
    tone: "bad",
    role: "alert",
    defaultTitle: "Unable to load telemetry"
  },
  daemon_offline: {
    tone: "bad",
    role: "alert",
    defaultTitle: "Fedora Intelligence daemon is offline"
  },
  stale: {
    tone: "warn",
    role: "status",
    defaultTitle: "Telemetry may be stale"
  },
  permission_limited: {
    tone: "muted",
    role: "status",
    defaultTitle: "Visibility limited by unprivileged permissions"
  },
  empty: {
    tone: "good",
    role: "status",
    defaultTitle: "Nothing to report"
  }
};
function StateBanner({
  kind,
  title,
  message,
  actionLabel,
  onAction,
  className = ""
}) {
  const meta = BANNER_META[kind];
  const heading = title ?? meta.defaultTitle;
  return /* @__PURE__ */ jsxs11(
    "div",
    {
      role: meta.role,
      "data-fi-banner": kind,
      className: `fi-banner fi-banner-${kind} ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsxs11("div", { className: "flex min-w-0 flex-col gap-1", children: [
          /* @__PURE__ */ jsxs11("div", { className: "flex items-center gap-2 text-xs font-semibold text-(--fi-text-primary)", children: [
            kind === "permission_limited" ? /* @__PURE__ */ jsx13(UiIcon, { name: "lock", size: 13, className: "text-(--fi-text-muted)" }) : /* @__PURE__ */ jsx13(StatusDot6, { tone: meta.tone }),
            /* @__PURE__ */ jsx13("span", { className: "fi-break", children: heading })
          ] }),
          message ? /* @__PURE__ */ jsx13("p", { className: "fi-break text-xs leading-relaxed text-(--fi-text-secondary)", children: message }) : null
        ] }),
        actionLabel && onAction ? /* @__PURE__ */ jsx13(
          ActionButton,
          {
            intent: kind === "error" || kind === "daemon_offline" ? "alert" : "primary",
            size: "sm",
            onClick: onAction,
            children: actionLabel
          }
        ) : null
      ]
    }
  );
}

// src/views/CollectorsView.tsx
import { jsx as jsx14, jsxs as jsxs12 } from "react/jsx-runtime";
function filterCollectors(collectors, statusFilter, freshnessFilter, searchText) {
  const q = searchText.trim().toLowerCase();
  return collectors.filter((item) => {
    if (statusFilter !== "all" && item.capability.status !== statusFilter) {
      return false;
    }
    if (freshnessFilter !== "all" && deriveFreshnessPresentation(item.freshness).state !== freshnessFilter) {
      return false;
    }
    if (q) {
      const label = formatCollectorLabel(item.collector).toLowerCase();
      const hit = item.collector.toLowerCase().includes(q) || label.includes(q) || (item.capability.reason?.toLowerCase().includes(q) ?? false) || item.capability.available_features.some((f) => f.toLowerCase().includes(q)) || item.capability.unavailable_features.some((f) => f.toLowerCase().includes(q));
      if (!hit) return false;
    }
    return true;
  });
}
function CollectorsView({
  ctx,
  capabilitiesFreshness,
  isLoading,
  error,
  selectedCollector,
  onSelectCollector,
  onRefresh,
  onOpenDomain,
  onOpenObservation
}) {
  const [statusFilter, setStatusFilter] = useState("all");
  const [freshnessFilter, setFreshnessFilter] = useState("all");
  const [searchText, setSearchText] = useState("");
  const journalQuery = useJournalProbeQuery(ctx, true);
  const collectors = capabilitiesFreshness?.collectors ?? [];
  const selectedItem = useMemo2(
    () => selectedCollector ? collectors.find((c) => c.collector === selectedCollector) ?? null : null,
    [collectors, selectedCollector]
  );
  const selectedDomain = selectedItem ? collectorToDomain(selectedItem.collector) : null;
  const assocObsQuery = useDomainObservationsQuery(
    ctx,
    selectedDomain ?? "hardware",
    25,
    selectedDomain !== null
  );
  const filteredCollectors = useMemo2(
    () => filterCollectors(collectors, statusFilter, freshnessFilter, searchText),
    [collectors, statusFilter, freshnessFilter, searchText]
  );
  const totalCount = collectors.length;
  const availableCount = collectors.filter((c) => c.capability.status === "available").length;
  const degradedCount = collectors.filter((c) => c.capability.status === "degraded").length;
  const unavailableCount = collectors.filter((c) => c.capability.status === "unavailable").length;
  const failingCount = collectors.filter((c) => (c.freshness?.consecutive_failures ?? 0) > 0).length;
  const staleCount = collectors.filter((c) => c.freshness?.stale === true).length;
  const availableButStaleCount = collectors.filter(
    (c) => c.capability.status === "available" && c.freshness?.stale === true
  ).length;
  const selects = [
    {
      id: "fi-col-status",
      label: "Capability Availability",
      value: statusFilter,
      options: [
        { value: "all", label: "All capabilities" },
        ...ALL_COLLECTOR_STATUSES.map((s) => ({
          value: s,
          label: s.charAt(0).toUpperCase() + s.slice(1)
        }))
      ],
      onChange: (v) => setStatusFilter(v === "all" ? "all" : v)
    },
    {
      id: "fi-col-freshness",
      label: "Freshness State",
      value: freshnessFilter,
      options: [
        { value: "all", label: "All freshness" },
        { value: "fresh", label: "Fresh" },
        { value: "aging", label: "Aging (UI)" },
        { value: "stale", label: "Stale" },
        { value: "unavailable", label: "Unavailable" },
        { value: "unknown", label: "Unknown" }
      ],
      onChange: (v) => setFreshnessFilter(v === "all" ? "all" : v)
    }
  ];
  const hasActiveFilters = statusFilter !== "all" || freshnessFilter !== "all" || searchText.trim().length > 0;
  const handleReset = () => {
    setStatusFilter("all");
    setFreshnessFilter("all");
    setSearchText("");
  };
  return /* @__PURE__ */ jsxs12("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs12(
      "section",
      {
        "aria-label": "Collectors and freshness overview",
        className: "fi-card flex flex-col gap-3.5 p-5",
        children: [
          /* @__PURE__ */ jsxs12("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs12("div", { className: "flex flex-col gap-0.5", children: [
              /* @__PURE__ */ jsx14("h2", { className: "text-sm font-semibold text-(--fi-text-primary)", children: "Collectors & Freshness" }),
              /* @__PURE__ */ jsx14("p", { className: "text-xs text-(--fi-text-secondary)", children: "Capability availability and observation freshness are tracked independently. A permission-limited feature is not a collector failure." })
            ] }),
            /* @__PURE__ */ jsx14(ActionButton, { intent: "secondary", size: "sm", onClick: onRefresh, children: "Refresh Inventory" })
          ] }),
          /* @__PURE__ */ jsxs12("div", { className: "grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6", children: [
            /* @__PURE__ */ jsx14(MetricCard, { label: "Known Collectors", value: String(totalCount) }),
            /* @__PURE__ */ jsx14(MetricCard, { label: "Available", value: String(availableCount) }),
            /* @__PURE__ */ jsx14(MetricCard, { label: "Degraded", value: String(degradedCount) }),
            /* @__PURE__ */ jsx14(MetricCard, { label: "Unavailable", value: String(unavailableCount) }),
            /* @__PURE__ */ jsx14(MetricCard, { label: "Consecutive Failures", value: String(failingCount) }),
            /* @__PURE__ */ jsx14(MetricCard, { label: "Stale", value: String(staleCount) })
          ] }),
          availableButStaleCount > 0 ? /* @__PURE__ */ jsx14(
            StateBanner,
            {
              kind: "stale",
              title: `${availableButStaleCount} available collector(s) have stale data`,
              message: "Capability remains available, but the last successful collection exceeded the freshness threshold."
            }
          ) : null
        ]
      }
    ),
    journalQuery.data?.probe ? /* @__PURE__ */ jsxs12(
      "section",
      {
        "aria-label": "Journal probe security policy",
        className: "fi-card-inset flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs",
        children: [
          /* @__PURE__ */ jsxs12("div", { className: "flex flex-wrap items-center gap-2", children: [
            /* @__PURE__ */ jsx14("span", { className: "font-medium text-(--ui-text-primary)", children: "Journal Scope Policy:" }),
            /* @__PURE__ */ jsxs12(Badge2, { variant: "default", children: [
              "FI_JOURNAL_SCOPE=",
              journalQuery.data.probe.journal_scope
            ] }),
            /* @__PURE__ */ jsxs12("span", { className: "text-(--ui-text-secondary)", children: [
              "System journal:",
              " ",
              journalQuery.data.probe.system_journal_policy_disabled ? "Disabled by policy" : journalQuery.data.probe.system_journal_readable ? "Readable" : "Unavailable"
            ] })
          ] }),
          /* @__PURE__ */ jsxs12("span", { className: "font-mono text-(--ui-text-tertiary)", children: [
            "Payload cap:",
            " ",
            journalQuery.data.probe.data_threshold_bytes !== null ? `${journalQuery.data.probe.data_threshold_bytes} bytes` : "Unavailable",
            " ",
            "\xB7 Cached: ",
            journalQuery.data.probe.cached ? "yes" : "no"
          ] })
        ]
      }
    ) : null,
    /* @__PURE__ */ jsx14(
      FilterBar,
      {
        ariaLabel: "Filter collectors",
        selects,
        searchValue: searchText,
        searchPlaceholder: "Search collector name or feature...",
        onSearchChange: setSearchText,
        hasActiveFilters,
        onReset: handleReset
      }
    ),
    error ? /* @__PURE__ */ jsx14(
      StateBanner,
      {
        kind: error instanceof ApiClientError && error.kind === "daemon_offline" ? "daemon_offline" : "error",
        title: error instanceof ApiClientError && error.kind === "daemon_offline" ? "Fedora Intelligence daemon is unreachable" : "Failed loading collector inventory",
        message: error instanceof Error ? error.message : String(error),
        actionLabel: "Retry",
        onAction: onRefresh
      }
    ) : null,
    /* @__PURE__ */ jsxs12("div", { className: "grid grid-cols-1 gap-4 lg:grid-cols-12", children: [
      /* @__PURE__ */ jsx14(
        "section",
        {
          "aria-label": "Collector inventory",
          className: `flex flex-col gap-2.5 ${selectedItem ? "lg:col-span-7" : "lg:col-span-12"}`,
          children: isLoading && collectors.length === 0 ? /* @__PURE__ */ jsx14(
            StateBanner,
            {
              kind: "loading",
              title: "Loading collector inventory...",
              message: "Fetching capability and freshness telemetry from fi-daemon."
            }
          ) : filteredCollectors.length === 0 ? /* @__PURE__ */ jsx14(
            StateBanner,
            {
              kind: "empty",
              title: "No collectors match current filters",
              message: collectors.length === 0 ? "No collectors were reported by /daemon/capabilities/freshness." : "Clear or adjust capability and freshness filters to see other collectors."
            }
          ) : filteredCollectors.map((item) => /* @__PURE__ */ jsx14(
            CollectorCard,
            {
              item,
              selected: item.collector === selectedCollector,
              onSelect: (name) => onSelectCollector(name === selectedCollector ? null : name)
            },
            item.collector
          ))
        }
      ),
      selectedItem ? /* @__PURE__ */ jsx14("div", { className: "lg:col-span-5", children: /* @__PURE__ */ jsx14(
        CollectorDetail,
        {
          item: selectedItem,
          associatedObservations: selectedDomain ? assocObsQuery.data?.items ?? [] : [],
          onClose: () => onSelectCollector(null),
          onOpenDomain,
          onOpenObservation
        }
      ) }) : null
    ] })
  ] });
}

// src/views/DomainsView.tsx
import { StatusDot as StatusDot7 } from "@hermes/plugin-sdk";

// src/components/DomainHeader.tsx
import { Badge as Badge3 } from "@hermes/plugin-sdk";
import { Fragment as Fragment2, jsx as jsx15, jsxs as jsxs13 } from "react/jsx-runtime";
function DomainHeader({
  domain,
  assessment,
  collectorInfo,
  onBackToOverview
}) {
  const meta = DOMAIN_META[domain];
  const severity = assessment?.severity ?? "unknown";
  const sevVars = SEVERITY_CSS_VARS[severity];
  const collectorStatus = collectorInfo?.capability.status ?? "unknown";
  const isStale = assessment?.stale === true || collectorInfo?.freshness?.stale === true ? true : assessment || collectorInfo?.freshness ? false : null;
  return /* @__PURE__ */ jsxs13("div", { className: "flex flex-col gap-3", children: [
    /* @__PURE__ */ jsxs13(
      "section",
      {
        "aria-label": `${meta.label} domain health header`,
        className: "fi-card flex flex-col gap-3.5 p-4",
        style: { borderTop: `2px solid ${sevVars.color}` },
        children: [
          /* @__PURE__ */ jsxs13("div", { className: "flex flex-wrap items-start justify-between gap-3", children: [
            /* @__PURE__ */ jsxs13("div", { className: "flex items-start gap-3", children: [
              /* @__PURE__ */ jsx15(
                "span",
                {
                  className: "fi-icon-badge",
                  style: {
                    background: sevVars.soft,
                    borderColor: sevVars.border,
                    color: sevVars.text
                  },
                  children: /* @__PURE__ */ jsx15(DomainIcon, { domain, size: 16 })
                }
              ),
              /* @__PURE__ */ jsxs13("div", { className: "flex flex-col gap-1", children: [
                /* @__PURE__ */ jsxs13("div", { className: "flex flex-wrap items-center gap-2", children: [
                  /* @__PURE__ */ jsxs13("h2", { className: "text-sm font-semibold text-(--fi-text-primary)", children: [
                    meta.label,
                    " Intelligence"
                  ] }),
                  /* @__PURE__ */ jsx15(SeverityBadge, { severity }),
                  /* @__PURE__ */ jsx15(
                    AvailabilityBadge,
                    {
                      availability: collectorStatus,
                      reason: collectorInfo?.capability.reason
                    }
                  ),
                  /* @__PURE__ */ jsx15("span", { className: "fi-pill", children: meta.cadenceLabel })
                ] }),
                /* @__PURE__ */ jsx15("p", { className: "text-xs text-(--fi-text-secondary)", children: meta.subtitle })
              ] })
            ] }),
            /* @__PURE__ */ jsxs13("div", { className: "flex items-center gap-2.5", children: [
              /* @__PURE__ */ jsx15(
                FreshnessBadge,
                {
                  stale: isStale,
                  ageSeconds: collectorInfo?.freshness?.age_seconds ?? null,
                  timestamp: assessment?.evaluated_at ?? collectorInfo?.freshness?.last_success_at
                }
              ),
              /* @__PURE__ */ jsxs13(ActionButton, { intent: "quiet", size: "sm", onClick: onBackToOverview, children: [
                /* @__PURE__ */ jsx15(UiIcon, { name: "chevron-left", size: 12 }),
                /* @__PURE__ */ jsx15("span", { children: "Overview" })
              ] })
            ] })
          ] }),
          /* @__PURE__ */ jsx15("p", { className: "text-xs leading-relaxed text-(--fi-text-primary)", children: assessment?.summary ?? `Waiting for ${meta.label.toLowerCase()} domain health assessment.` }),
          /* @__PURE__ */ jsxs13("div", { className: "flex flex-wrap items-center gap-3 text-xs text-(--fi-text-muted)", children: [
            /* @__PURE__ */ jsxs13("span", { children: [
              "Confidence: ",
              assessment?.confidence ?? "unknown"
            ] }),
            /* @__PURE__ */ jsx15("span", { children: "\xB7" }),
            /* @__PURE__ */ jsxs13("span", { className: "tabular-nums", children: [
              "Observations: ",
              assessment?.observation_count ?? 0
            ] }),
            collectorInfo?.freshness?.last_duration_ms !== null && collectorInfo?.freshness?.last_duration_ms !== void 0 ? /* @__PURE__ */ jsxs13(Fragment2, { children: [
              /* @__PURE__ */ jsx15("span", { children: "\xB7" }),
              /* @__PURE__ */ jsxs13("span", { className: "font-mono tabular-nums", children: [
                "Last collect: ",
                collectorInfo.freshness.last_duration_ms.toFixed(1),
                " ms"
              ] })
            ] }) : null
          ] })
        ]
      }
    ),
    assessment && assessment.data_quality_notes.length > 0 ? /* @__PURE__ */ jsxs13(
      "section",
      {
        "aria-label": "Data quality and permission notes",
        className: "fi-card-inset flex flex-col gap-1.5 px-4 py-3",
        children: [
          /* @__PURE__ */ jsx15("span", { className: "fi-section-title", children: "Data Quality & Capability Notes" }),
          /* @__PURE__ */ jsx15("ul", { className: "list-disc space-y-1 pl-4 text-xs text-(--fi-text-secondary)", children: assessment.data_quality_notes.map((note) => /* @__PURE__ */ jsx15("li", { children: note }, note)) })
        ]
      }
    ) : null,
    assessment && assessment.findings.length > 0 ? /* @__PURE__ */ jsxs13("section", { "aria-label": "Evaluated health findings", className: "flex flex-col gap-2", children: [
      /* @__PURE__ */ jsxs13("span", { className: "fi-section-title", children: [
        "Evaluated Findings (",
        assessment.findings.length,
        ")"
      ] }),
      /* @__PURE__ */ jsx15("div", { className: "flex flex-col gap-2", children: assessment.findings.map((finding) => /* @__PURE__ */ jsxs13(
        "div",
        {
          className: "fi-card flex flex-col gap-1.5 p-3.5",
          style: { borderLeft: `3px solid ${SEVERITY_CSS_VARS[finding.severity].color}` },
          children: [
            /* @__PURE__ */ jsxs13("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
              /* @__PURE__ */ jsxs13("div", { className: "flex flex-wrap items-center gap-2", children: [
                /* @__PURE__ */ jsx15(SeverityBadge, { severity: finding.severity }),
                /* @__PURE__ */ jsx15("span", { className: "text-xs font-semibold text-(--fi-text-primary)", children: finding.title })
              ] }),
              /* @__PURE__ */ jsx15(Badge3, { variant: "default", children: finding.is_incident_candidate ? "Incident candidate" : "Informational context" })
            ] }),
            /* @__PURE__ */ jsx15("p", { className: "text-xs leading-relaxed text-(--fi-text-secondary)", children: finding.explanation }),
            /* @__PURE__ */ jsxs13("span", { className: "font-mono text-[11px] text-(--fi-text-muted)", children: [
              finding.rule_id,
              " \xB7 ",
              finding.provenance
            ] })
          ]
        },
        `${finding.rule_id}-${finding.fingerprint}`
      )) })
    ] }) : null
  ] });
}

// src/components/ObservationCard.tsx
import { jsx as jsx16, jsxs as jsxs14 } from "react/jsx-runtime";
function ObservationCard({ observation }) {
  return /* @__PURE__ */ jsxs14("div", { className: "fi-card-inset flex flex-col gap-1.5 p-3", children: [
    /* @__PURE__ */ jsxs14("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
      /* @__PURE__ */ jsx16("span", { className: "text-xs font-medium text-(--fi-text-primary)", children: formatFeatureName(observation.feature) }),
      /* @__PURE__ */ jsxs14("div", { className: "flex flex-wrap items-center gap-2", children: [
        /* @__PURE__ */ jsx16(
          AvailabilityBadge,
          {
            availability: observation.availability,
            reason: observation.availability_reason
          }
        ),
        /* @__PURE__ */ jsx16(
          FreshnessBadge,
          {
            stale: observation.freshness.stale,
            ageSeconds: observation.freshness.age_seconds,
            timestamp: observation.collected_at
          }
        )
      ] })
    ] }),
    /* @__PURE__ */ jsx16("div", { className: "fi-break text-xs text-(--fi-text-secondary)", children: summarizeObservationValue(observation) }),
    observation.availability_reason ? /* @__PURE__ */ jsx16("div", { className: "fi-break text-xs text-(--fi-text-muted)", children: observation.availability_reason }) : null,
    /* @__PURE__ */ jsxs14("div", { className: "flex flex-wrap items-center gap-2 font-mono text-[11px] text-(--fi-text-muted)", children: [
      /* @__PURE__ */ jsx16("span", { children: observation.provenance }),
      /* @__PURE__ */ jsx16("span", { children: "\xB7" }),
      /* @__PURE__ */ jsxs14("span", { children: [
        "confidence=",
        observation.confidence
      ] }),
      /* @__PURE__ */ jsx16("span", { children: "\xB7" }),
      /* @__PURE__ */ jsxs14("span", { children: [
        "collector=",
        observation.source_collector
      ] })
    ] })
  ] });
}

// src/components/ProgressBar.tsx
import { jsx as jsx17, jsxs as jsxs15 } from "react/jsx-runtime";
function clampPercent(value) {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, value));
}
var TONE_FILL = {
  accent: "var(--fi-accent)",
  healthy: "var(--fi-healthy)",
  attention: "var(--fi-attention)",
  warning: "var(--fi-warning)",
  critical: "var(--fi-critical)"
};
function ProgressBar({
  value,
  label,
  valueText,
  thresholdStart,
  thresholdEnd,
  tone = "accent",
  className = ""
}) {
  const pct = clampPercent(value);
  const hasRange = typeof thresholdStart === "number" && typeof thresholdEnd === "number" && thresholdEnd >= thresholdStart;
  const rangeStart = hasRange ? clampPercent(thresholdStart) : 0;
  const rangeWidth = hasRange ? clampPercent(thresholdEnd) - rangeStart : 0;
  return /* @__PURE__ */ jsxs15("div", { className: `flex flex-col gap-1.5 ${className}`.trim(), children: [
    /* @__PURE__ */ jsxs15("div", { className: "flex items-center justify-between gap-2 text-xs", children: [
      /* @__PURE__ */ jsx17("span", { className: "font-medium text-(--fi-text-secondary)", children: label }),
      /* @__PURE__ */ jsx17("span", { className: "font-mono tabular-nums text-(--fi-text-primary)", children: valueText ?? `${pct.toFixed(1)}%` })
    ] }),
    /* @__PURE__ */ jsxs15(
      "div",
      {
        role: "progressbar",
        "aria-label": label,
        "aria-valuemin": 0,
        "aria-valuemax": 100,
        "aria-valuenow": Math.round(pct),
        className: "fi-progress-track",
        children: [
          hasRange ? /* @__PURE__ */ jsx17(
            "div",
            {
              "aria-hidden": "true",
              className: "absolute inset-y-0",
              style: {
                left: `${rangeStart}%`,
                width: `${rangeWidth}%`,
                background: "var(--fi-healthy-soft)",
                borderLeft: "1.5px solid var(--fi-healthy)",
                borderRight: "1.5px solid var(--fi-healthy)"
              }
            }
          ) : null,
          /* @__PURE__ */ jsx17(
            "div",
            {
              className: "fi-progress-fill",
              style: { width: `${pct}%`, background: TONE_FILL[tone] }
            }
          )
        ]
      }
    )
  ] });
}

// src/views/domains/HardwareView.tsx
import { Fragment as Fragment3, jsx as jsx18, jsxs as jsxs16 } from "react/jsx-runtime";
function HardwareView({ observations, hostMetrics }) {
  const cpuObs = findObservation(observations, "cpu_scaling");
  const pkgTempObs = findObservation(observations, "cpu_package_temp");
  const maxSensorObs = findObservation(observations, "thermal_sensors_max");
  const fanObs = findObservation(observations, "fan_telemetry");
  const gpuObs = findObservation(observations, "discrete_gpu");
  const cpu = asObj(cpuObs?.value);
  const maxSensor = asObj(maxSensorObs?.value);
  const fans = asArr(fanObs?.value).map(asObj).filter((f) => f !== null);
  const gpu = asObj(gpuObs?.value);
  const curMhz = asNum(cpu?.current_freq_mhz);
  const minMhz = asNum(cpu?.min_freq_mhz);
  const maxMhz = asNum(cpu?.max_freq_mhz);
  const freqPct = curMhz !== null && maxMhz !== null && maxMhz > 0 ? Math.min(100, curMhz / maxMhz * 100) : null;
  if (observations.length === 0 && !hostMetrics) {
    return /* @__PURE__ */ jsx18(
      StateBanner,
      {
        kind: "empty",
        title: "No hardware observations available",
        message: "Hardware telemetry has not been reported by fi-daemon yet."
      }
    );
  }
  return /* @__PURE__ */ jsxs16("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs16("section", { "aria-label": "Processor and frequency scaling", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsx18("h3", { className: "fi-section-title", children: "Processor & Scaling" }),
      cpu ? /* @__PURE__ */ jsxs16("div", { className: "fi-card flex flex-col gap-3.5 p-4", children: [
        /* @__PURE__ */ jsxs16("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
          /* @__PURE__ */ jsxs16("div", { className: "flex flex-col gap-0.5", children: [
            /* @__PURE__ */ jsx18("span", { className: "text-sm font-medium text-(--ui-text-primary)", children: asStr(cpu.model_name) ?? "Processor identity unavailable" }),
            /* @__PURE__ */ jsxs16("span", { className: "text-xs text-(--ui-text-secondary)", children: [
              asStr(cpu.vendor_id) ?? "Unknown vendor",
              " \xB7 ",
              asStr(cpu.architecture) ?? "Unknown arch",
              " \xB7",
              " ",
              asNum(cpu.physical_cores) ?? "?",
              " cores / ",
              asNum(cpu.logical_cpus) ?? "?",
              " threads"
            ] })
          ] }),
          cpuObs ? /* @__PURE__ */ jsx18(AvailabilityBadge, { availability: cpuObs.availability }) : null
        ] }),
        /* @__PURE__ */ jsxs16("div", { className: "grid grid-cols-1 gap-2.5 sm:grid-cols-3", children: [
          /* @__PURE__ */ jsx18(MetricCard, { label: "Scaling Driver", value: asStr(cpu.scaling_driver) ?? "Unavailable", mono: true }),
          /* @__PURE__ */ jsx18(MetricCard, { label: "Governor", value: asStr(cpu.scaling_governor) ?? "Unavailable", mono: true }),
          /* @__PURE__ */ jsx18(
            MetricCard,
            {
              label: "Energy Preference",
              value: asStr(cpu.energy_performance_preference) ?? "Unavailable",
              mono: true
            }
          )
        ] }),
        freqPct !== null ? /* @__PURE__ */ jsx18(
          ProgressBar,
          {
            label: "Current Frequency",
            value: freqPct,
            valueText: `${formatMhz(curMhz)} (range ${formatMhz(minMhz)} \u2013 ${formatMhz(maxMhz)})`
          }
        ) : null
      ] }) : /* @__PURE__ */ jsx18(
        StateBanner,
        {
          kind: "empty",
          title: "Processor scaling data unavailable",
          message: cpuObs?.availability_reason ?? "CPU topology or cpufreq telemetry not exposed."
        }
      )
    ] }),
    /* @__PURE__ */ jsxs16("section", { "aria-label": "Thermal sensors and cooling", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsx18("h3", { className: "fi-section-title", children: "Thermals & Cooling" }),
      /* @__PURE__ */ jsxs16("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-3", children: [
        /* @__PURE__ */ jsx18(
          MetricCard,
          {
            label: "CPU Package Temp",
            value: pkgTempObs?.availability === "available" ? formatTempC(pkgTempObs.value) : "Unavailable",
            subtext: pkgTempObs?.availability_reason ?? (pkgTempObs ? `Source: ${pkgTempObs.provenance}` : null),
            badge: pkgTempObs ? /* @__PURE__ */ jsx18(AvailabilityBadge, { availability: pkgTempObs.availability }) : null
          }
        ),
        /* @__PURE__ */ jsx18(
          MetricCard,
          {
            label: "Peak Hardware Sensor",
            value: maxSensor ? formatTempC(maxSensor.temp_c) : "Unavailable",
            subtext: maxSensor ? `${asStr(maxSensor.label) ?? asStr(maxSensor.driver) ?? "Sensor"} \xB7 ${asNum(maxSensor.sensor_count) ?? "?"} active, ${asNum(maxSensor.filtered_count) ?? 0} invalid/inactive filtered` : "No hwmon peak sensor reported"
          }
        ),
        /* @__PURE__ */ jsx18(
          MetricCard,
          {
            label: "Cooling Fan",
            value: fans.length > 0 && asNum(fans[0]?.rpm) !== null ? `${asNum(fans[0]?.rpm)} RPM` : fanObs?.availability === "not_detected" ? "Not detected" : "Unavailable",
            subtext: fans.length > 0 ? `${asStr(fans[0]?.driver) ?? "fan"} \xB7 level=${asStr(fans[0]?.level) ?? "unknown"}${asNum(fans[0]?.rpm) === 0 && asStr(fans[0]?.level) === "auto" ? " (0 RPM idle under auto control is normal)" : ""}` : fanObs?.availability_reason,
            badge: fanObs ? /* @__PURE__ */ jsx18(AvailabilityBadge, { availability: fanObs.availability }) : null
          }
        )
      ] })
    ] }),
    /* @__PURE__ */ jsxs16("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2", children: [
      /* @__PURE__ */ jsxs16("section", { "aria-label": "System memory", className: "fi-card flex flex-col gap-2.5 p-4", children: [
        /* @__PURE__ */ jsx18("span", { className: "fi-section-title", children: "System Memory" }),
        hostMetrics && hostMetrics.mem_used_percent !== null ? /* @__PURE__ */ jsxs16(Fragment3, { children: [
          /* @__PURE__ */ jsx18(
            ProgressBar,
            {
              label: "Memory Utilization",
              value: hostMetrics.mem_used_percent,
              valueText: `${hostMetrics.mem_used_percent.toFixed(1)}%`
            }
          ),
          /* @__PURE__ */ jsxs16("div", { className: "flex flex-wrap items-center justify-between gap-2 text-xs text-(--ui-text-secondary)", children: [
            /* @__PURE__ */ jsxs16("span", { children: [
              "Total: ",
              formatBytes(hostMetrics.mem_total_bytes)
            ] }),
            /* @__PURE__ */ jsxs16("span", { children: [
              "Available: ",
              formatBytes(hostMetrics.mem_available_bytes)
            ] })
          ] })
        ] }) : /* @__PURE__ */ jsx18("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Memory telemetry unavailable." })
      ] }),
      /* @__PURE__ */ jsxs16("section", { "aria-label": "Graphics devices", className: "fi-card flex flex-col gap-2.5 p-4", children: [
        /* @__PURE__ */ jsxs16("div", { className: "flex items-center justify-between gap-2", children: [
          /* @__PURE__ */ jsx18("span", { className: "fi-section-title", children: "Graphics & Discrete GPU" }),
          gpuObs ? /* @__PURE__ */ jsx18(
            AvailabilityBadge,
            {
              availability: gpuObs.availability,
              reason: gpuObs.availability_reason
            }
          ) : null
        ] }),
        gpu ? /* @__PURE__ */ jsxs16(Fragment3, { children: [
          /* @__PURE__ */ jsx18("div", { className: "text-xs text-(--ui-text-primary)", children: asBoolVal(gpu.detected) === true ? "Discrete GPU detected" : "Integrated graphics only (no discrete GPU present \u2014 normal)" }),
          /* @__PURE__ */ jsxs16("div", { className: "font-mono text-xs text-(--ui-text-secondary)", children: [
            "DRM devices: ",
            asStrList(gpu.drm_cards).join(", ") || "None",
            " \xB7 Drivers:",
            " ",
            asStrList(gpu.drivers).join(", ") || "None"
          ] })
        ] }) : /* @__PURE__ */ jsx18("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Graphics telemetry unavailable." })
      ] })
    ] })
  ] });
}

// src/views/domains/NetworkView.tsx
import { Badge as Badge4 } from "@hermes/plugin-sdk";
import { jsx as jsx19, jsxs as jsxs17 } from "react/jsx-runtime";
function classificationLabel(cls) {
  switch (cls) {
    case "known_expected_application":
      return "Known Expected Application (Info)";
    case "loopback_only":
      return "Loopback Only";
    case "permission_limited_listener":
      return "Permission-Limited Attribution";
    case "unidentified_listener":
      return "Unidentified Listener";
    default:
      return "Unknown";
  }
}
function listenerSortRank(cls) {
  if (cls === "known_expected_application") return 0;
  if (cls === "unidentified_listener") return 1;
  if (cls === "permission_limited_listener") return 2;
  return 3;
}
function NetworkView({ observations }) {
  const nmObs = findObservation(observations, "network_connectivity");
  const dnsObs = findObservation(observations, "dns_status");
  const fwObs = findObservation(observations, "firewall_status");
  const listenerObs = filterObservationsByPrefix(observations, "listener:");
  const nm = asObj(nmObs?.value);
  const dns = asObj(dnsObs?.value);
  const fw = asObj(fwObs?.value);
  if (observations.length === 0) {
    return /* @__PURE__ */ jsx19(
      StateBanner,
      {
        kind: "empty",
        title: "No network observations available",
        message: "NetworkManager, DNS, FirewallD, and socket telemetry has not been reported yet."
      }
    );
  }
  const sortedListeners = [...listenerObs].sort((a, b) => {
    const ao = asObj(a.value);
    const bo = asObj(b.value);
    const rDiff = listenerSortRank(asStr(ao?.classification)) - listenerSortRank(asStr(bo?.classification));
    if (rDiff !== 0) return rDiff;
    return (asNum(ao?.port) ?? 0) - (asNum(bo?.port) ?? 0);
  });
  return /* @__PURE__ */ jsxs17("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs17("section", { "aria-label": "Connectivity, DNS, and Firewall posture", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsx19("h3", { className: "fi-section-title", children: "Connectivity, DNS & Firewall" }),
      /* @__PURE__ */ jsxs17("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-3", children: [
        /* @__PURE__ */ jsx19(
          MetricCard,
          {
            label: "NetworkManager",
            value: asStr(nm?.state) ?? "Unavailable",
            subtext: nm ? `Connectivity: ${asStr(nm.connectivity) ?? "unknown"} \xB7 Active connections: ${asNum(nm.active_connection_count) ?? "?"}${asBoolVal(nm.tailscale_present) ? " \xB7 Tailscale active" : ""}` : nmObs?.availability_reason,
            badge: nmObs ? /* @__PURE__ */ jsx19(AvailabilityBadge, { availability: nmObs.availability }) : null
          }
        ),
        /* @__PURE__ */ jsx19(
          MetricCard,
          {
            label: "DNS (systemd-resolved)",
            value: asBoolVal(dns?.service_available) === true ? `${asNum(dns?.server_count) ?? "?"} resolver(s)` : "Unavailable",
            subtext: dns ? `Search: ${asStrList(dns.search_domains).join(", ") || "none"} \xB7 Stub: ${asStr(dns.stub_listener) ?? "?"} \xB7 DNSSEC: ${asStr(dns.dnssec) ?? "?"}` : dnsObs?.availability_reason,
            badge: dnsObs ? /* @__PURE__ */ jsx19(AvailabilityBadge, { availability: dnsObs.availability }) : null
          }
        ),
        /* @__PURE__ */ jsx19(
          MetricCard,
          {
            label: "FirewallD",
            value: fwObs?.availability === "permission_limited" ? "Permission-Limited" : asBoolVal(fw?.running) === true ? `Active (${asStr(fw?.default_zone) ?? "default"})` : asBoolVal(fw?.running) === false ? "Inactive" : "Unavailable",
            subtext: fw ? `Active zones: ${asStrList(fw.active_zones).join(", ") || "none"}` : fwObs?.availability_reason,
            badge: fwObs ? /* @__PURE__ */ jsx19(AvailabilityBadge, { availability: fwObs.availability }) : null
          }
        )
      ] })
    ] }),
    /* @__PURE__ */ jsxs17("section", { "aria-label": "Listening sockets and exposure context", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs17("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
        /* @__PURE__ */ jsxs17("h3", { className: "fi-section-title", children: [
          "Non-Loopback Listening Sockets (",
          sortedListeners.length,
          ")"
        ] }),
        /* @__PURE__ */ jsx19("span", { className: "text-xs text-(--fi-text-muted)", children: "External reachability is never verified by active scanning in M1" })
      ] }),
      sortedListeners.length === 0 ? /* @__PURE__ */ jsx19(
        StateBanner,
        {
          kind: "empty",
          title: "No non-loopback listeners reported",
          message: "No non-loopback TCP/UDP listening sockets were found in current observations."
        }
      ) : /* @__PURE__ */ jsx19("div", { className: "flex flex-col gap-2", children: sortedListeners.map((obs) => {
        const s = asObj(obs.value);
        if (!s) return null;
        const proto = asStr(s.protocol) ?? "?";
        const bind = asStr(s.bind_address) ?? "?";
        const port = asNum(s.port);
        const cls = asStr(s.classification);
        const appLabel = asStr(s.application_label);
        const unit = asStr(s.unit_name);
        const proc = asStr(s.process_name);
        const uid = asNum(s.owner_uid);
        const attrAvail = asStr(s.attribution_availability);
        const fwPermits = asBoolVal(s.firewall_permits_port);
        const fwZones = asStrList(s.firewall_permitted_zones);
        const ifaces = asStrList(s.potential_interfaces);
        const notes = asStrList(s.notes);
        return /* @__PURE__ */ jsxs17("div", { className: "fi-card flex flex-col gap-2 p-3.5", children: [
          /* @__PURE__ */ jsxs17("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs17("div", { className: "flex flex-wrap items-center gap-2", children: [
              /* @__PURE__ */ jsxs17("span", { className: "font-mono text-xs font-semibold text-(--ui-text-primary)", children: [
                proto,
                " ",
                bind,
                ":",
                port ?? "?"
              ] }),
              /* @__PURE__ */ jsx19(Badge4, { variant: "default", children: classificationLabel(cls) }),
              appLabel ? /* @__PURE__ */ jsx19(Badge4, { variant: "default", children: appLabel }) : null
            ] }),
            /* @__PURE__ */ jsx19("span", { className: "text-xs text-(--ui-text-tertiary)", children: "External reachability: Not verified" })
          ] }),
          /* @__PURE__ */ jsxs17("div", { className: "grid grid-cols-1 gap-1 text-xs text-(--ui-text-secondary) sm:grid-cols-3", children: [
            /* @__PURE__ */ jsxs17("span", { children: [
              "Process:",
              " ",
              attrAvail === "available" ? `${proc ?? "unknown"}${unit ? ` (${unit})` : ""}` : attrAvail === "permission_limited" ? `Permission-limited (UID ${uid ?? "?"})` : "Unattributed"
            ] }),
            /* @__PURE__ */ jsxs17("span", { children: [
              "Local Firewall:",
              " ",
              fwPermits === true ? `Permitted (${fwZones.join(", ") || "zone"})` : fwPermits === false ? "Not permitted by active zones" : "Unknown"
            ] }),
            /* @__PURE__ */ jsxs17("span", { children: [
              "Potential Interfaces: ",
              ifaces.length > 0 ? ifaces.join(", ") : "None matched"
            ] })
          ] }),
          notes.length > 0 ? /* @__PURE__ */ jsx19("p", { className: "text-xs text-(--ui-text-tertiary)", children: notes.join(" ") }) : null
        ] }, obs.observation_id);
      }) })
    ] })
  ] });
}

// src/views/domains/PowerView.tsx
import { Badge as Badge5 } from "@hermes/plugin-sdk";
import { Fragment as Fragment4, jsx as jsx20, jsxs as jsxs18 } from "react/jsx-runtime";
function formatChargeStateLabel(chargeState, thresholdPause) {
  if (thresholdPause || chargeState === "threshold_controlled") {
    return "Threshold-Controlled Pause";
  }
  switch (chargeState) {
    case "charging":
      return "Charging";
    case "discharging":
      return "Discharging";
    case "full":
      return "Full";
    case "not_charging":
      return "Not Charging";
    default:
      return "Unknown";
  }
}
function PowerView({ observations }) {
  const acObs = findObservation(observations, "ac_power");
  const chargeObs = findObservation(observations, "battery_charge");
  const healthObs = findObservation(observations, "battery_health");
  const profileObs = findObservation(observations, "power_profile");
  const charge = asObj(chargeObs?.value);
  const health = asObj(healthObs?.value);
  const profile = asObj(profileObs?.value);
  if (observations.length === 0) {
    return /* @__PURE__ */ jsx20(
      StateBanner,
      {
        kind: "empty",
        title: "No power observations available",
        message: "Power and battery telemetry has not been reported by fi-daemon yet."
      }
    );
  }
  const onAc = asBoolVal(acObs?.value) ?? asBoolVal(charge?.on_ac_power);
  const pct = asNum(charge?.percentage);
  const startThreshold = asNum(charge?.charge_start_threshold);
  const endThreshold = asNum(charge?.charge_end_threshold);
  const thresholdPause = asBoolVal(charge?.threshold_controlled_pause) === true;
  const chargeState = asStr(charge?.charge_state);
  const rawStatus = asStr(charge?.raw_status);
  const healthPct = asNum(health?.health_percent);
  const cycles = asNum(health?.cycle_count);
  const fullWh = asNum(health?.energy_full_wh);
  const designWh = asNum(health?.energy_full_design_wh);
  const activeProfile = asStr(profile?.active_profile);
  const availableProfiles = asStrList(profile?.available_profiles);
  const profileDriver = asStr(profile?.driver);
  return /* @__PURE__ */ jsxs18("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs18("section", { "aria-label": "Battery charge and thresholds", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs18("div", { className: "flex items-center justify-between gap-2", children: [
        /* @__PURE__ */ jsx20("h3", { className: "fi-section-title", children: "Charge Level & Thresholds" }),
        chargeObs ? /* @__PURE__ */ jsx20(
          AvailabilityBadge,
          {
            availability: chargeObs.availability,
            reason: chargeObs.availability_reason
          }
        ) : null
      ] }),
      chargeObs?.availability === "not_detected" ? /* @__PURE__ */ jsx20(
        StateBanner,
        {
          kind: "empty",
          title: "No battery detected",
          message: "No battery was reported via sysfs or UPower on this host."
        }
      ) : charge ? /* @__PURE__ */ jsxs18("div", { className: "fi-card flex flex-col gap-3.5 p-4", children: [
        /* @__PURE__ */ jsxs18("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
          /* @__PURE__ */ jsxs18("div", { className: "flex flex-wrap items-center gap-2", children: [
            /* @__PURE__ */ jsx20("span", { className: "text-sm font-semibold tabular-nums text-(--ui-text-primary)", children: formatPercent(pct, 0) }),
            /* @__PURE__ */ jsx20(Badge5, { variant: "default", children: formatChargeStateLabel(chargeState, thresholdPause) }),
            /* @__PURE__ */ jsx20(Badge5, { variant: "default", children: onAc === true ? "AC Connected" : onAc === false ? "On Battery" : "AC Unknown" })
          ] }),
          startThreshold !== null && endThreshold !== null ? /* @__PURE__ */ jsxs18("span", { className: "font-mono text-xs tabular-nums text-(--ui-text-secondary)", children: [
            "Thresholds: ",
            startThreshold,
            "% \u2013 ",
            endThreshold,
            "%"
          ] }) : null
        ] }),
        pct !== null ? /* @__PURE__ */ jsx20(
          ProgressBar,
          {
            label: "Current Charge",
            value: pct,
            valueText: formatPercent(pct, 0),
            thresholdStart: startThreshold,
            thresholdEnd: endThreshold
          }
        ) : null,
        thresholdPause ? /* @__PURE__ */ jsxs18("p", { className: "text-xs text-(--ui-text-secondary)", children: [
          "Charging is intentionally paused within the configured ",
          startThreshold ?? "?",
          "%\u2013",
          endThreshold ?? "?",
          "% hardware charge thresholds while on AC power (raw status:",
          " ",
          rawStatus ?? "Not charging",
          "). This is expected protective behavior, not a fault."
        ] }) : rawStatus ? /* @__PURE__ */ jsxs18("p", { className: "text-xs text-(--ui-text-tertiary)", children: [
          "Hardware status: ",
          rawStatus
        ] }) : null
      ] }) : /* @__PURE__ */ jsx20(
        StateBanner,
        {
          kind: "empty",
          title: "Battery charge telemetry unavailable",
          message: chargeObs?.availability_reason ?? "Unable to read current battery charge."
        }
      )
    ] }),
    /* @__PURE__ */ jsxs18("section", { "aria-label": "Battery health and long-term wear", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsx20("h3", { className: "fi-section-title", children: "Battery Health & Wear (Independent of Charge Level)" }),
      health ? /* @__PURE__ */ jsxs18("div", { className: "fi-card flex flex-col gap-3.5 p-4", children: [
        healthPct !== null ? /* @__PURE__ */ jsx20(
          ProgressBar,
          {
            label: "Retained Design Capacity",
            value: Math.min(100, healthPct),
            valueText: formatPercent(healthPct, 2)
          }
        ) : null,
        /* @__PURE__ */ jsxs18("div", { className: "grid grid-cols-1 gap-2.5 sm:grid-cols-3", children: [
          /* @__PURE__ */ jsx20(MetricCard, { label: "Battery Health", value: formatPercent(healthPct, 2) }),
          /* @__PURE__ */ jsx20(
            MetricCard,
            {
              label: "Cycle Count",
              value: cycles !== null ? `${cycles} cycles` : "Unavailable"
            }
          ),
          /* @__PURE__ */ jsx20(
            MetricCard,
            {
              label: "Full vs Design Capacity",
              value: fullWh !== null && designWh !== null ? `${fullWh.toFixed(2)} / ${designWh.toFixed(2)} Wh` : "Unavailable"
            }
          )
        ] })
      ] }) : /* @__PURE__ */ jsx20(
        StateBanner,
        {
          kind: "empty",
          title: "Battery health wear data unavailable",
          message: healthObs?.availability_reason ?? "Design capacity telemetry not available."
        }
      )
    ] }),
    /* @__PURE__ */ jsxs18("section", { "aria-label": "Power profile (read-only)", className: "fi-card flex flex-col gap-2.5 p-4", children: [
      /* @__PURE__ */ jsxs18("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
        /* @__PURE__ */ jsx20("span", { className: "fi-section-title", children: "System Power Profile (Read-Only)" }),
        profileObs ? /* @__PURE__ */ jsx20(
          AvailabilityBadge,
          {
            availability: profileObs.availability,
            reason: profileObs.availability_reason
          }
        ) : null
      ] }),
      profile ? /* @__PURE__ */ jsxs18(Fragment4, { children: [
        /* @__PURE__ */ jsxs18("div", { className: "flex flex-wrap items-center gap-2", children: [
          /* @__PURE__ */ jsx20("span", { className: "text-sm font-semibold text-(--ui-text-primary)", children: activeProfile ?? "Unavailable" }),
          profileDriver ? /* @__PURE__ */ jsxs18("span", { className: "font-mono text-xs text-(--ui-text-tertiary)", children: [
            "driver=",
            profileDriver
          ] }) : null
        ] }),
        availableProfiles.length > 0 ? /* @__PURE__ */ jsxs18("div", { className: "flex flex-wrap items-center gap-1.5 text-xs text-(--ui-text-secondary)", children: [
          /* @__PURE__ */ jsx20("span", { children: "Available profiles:" }),
          availableProfiles.map((p) => /* @__PURE__ */ jsx20(Badge5, { variant: "default", children: p === activeProfile ? `${p} (active)` : p }, p))
        ] }) : null,
        /* @__PURE__ */ jsx20("p", { className: "text-xs text-(--ui-text-tertiary)", children: "Read-only observation via UPower.PowerProfiles. Profile and threshold changes are disabled in M1." })
      ] }) : /* @__PURE__ */ jsx20("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Power profile telemetry unavailable." })
    ] })
  ] });
}

// src/views/domains/SecurityView.tsx
import { Badge as Badge6 } from "@hermes/plugin-sdk";
import { jsx as jsx21, jsxs as jsxs19 } from "react/jsx-runtime";
function SecurityView({ observations, journalProbe, onOpenNetwork }) {
  const seObs = findObservation(observations, "selinux_status");
  const auditObs = findObservation(observations, "audit_avc_visibility");
  const kernelObs = findObservation(observations, "kernel_security_posture");
  const listenerSumObs = findObservation(observations, "listener_exposure_summary");
  const se = asObj(seObs?.value);
  const audit = asObj(auditObs?.value);
  const kernel = asObj(kernelObs?.value);
  const lsum = asObj(listenerSumObs?.value);
  if (observations.length === 0 && !journalProbe) {
    return /* @__PURE__ */ jsx21(
      StateBanner,
      {
        kind: "empty",
        title: "No security observations available",
        message: "SELinux, audit visibility, and kernel security telemetry has not been reported yet."
      }
    );
  }
  const avcCount = asNum(audit?.avc_record_count);
  const journalScope = journalProbe?.probe?.journal_scope ?? asStr(audit?.journal_scope) ?? "user_only";
  const dataThreshold = journalProbe?.probe?.data_threshold_bytes ?? null;
  return /* @__PURE__ */ jsxs19("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs19("section", { "aria-label": "SELinux enforcement posture", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs19("div", { className: "flex items-center justify-between gap-2", children: [
        /* @__PURE__ */ jsx21("h3", { className: "fi-section-title", children: "SELinux Posture" }),
        seObs ? /* @__PURE__ */ jsx21(AvailabilityBadge, { availability: seObs.availability, reason: seObs.availability_reason }) : null
      ] }),
      se ? /* @__PURE__ */ jsxs19("div", { className: "grid grid-cols-1 gap-2.5 sm:grid-cols-4", children: [
        /* @__PURE__ */ jsx21(
          MetricCard,
          {
            label: "Observed Mode",
            value: asStr(se.mode) ?? "unknown",
            subtext: asBoolVal(se.enabled) === true ? "SELinux enabled" : "Not enabled"
          }
        ),
        /* @__PURE__ */ jsx21(
          MetricCard,
          {
            label: "Configured Mode",
            value: asStr(se.configured_mode) ?? "Unavailable",
            subtext: "/etc/selinux/config"
          }
        ),
        /* @__PURE__ */ jsx21(
          MetricCard,
          {
            label: "Policy Type",
            value: asStr(se.policy_type) ?? "Unavailable",
            subtext: asNum(se.policy_version) !== null ? `Policy v${asNum(se.policy_version)}` : null
          }
        ),
        /* @__PURE__ */ jsx21(
          MetricCard,
          {
            label: "selinuxfs",
            value: asBoolVal(se.selinuxfs_mounted) === true ? "Mounted" : "Not mounted"
          }
        )
      ] }) : /* @__PURE__ */ jsx21(
        StateBanner,
        {
          kind: "empty",
          title: "SELinux status unavailable",
          message: seObs?.availability_reason ?? "Unable to read SELinux runtime state."
        }
      )
    ] }),
    /* @__PURE__ */ jsxs19("section", { "aria-label": "Audit and journal visibility boundaries", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsx21("h3", { className: "fi-section-title", children: "Audit & Journal Visibility Boundaries" }),
      /* @__PURE__ */ jsxs19("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2", children: [
        /* @__PURE__ */ jsxs19("div", { className: "fi-card flex flex-col gap-2 p-4", children: [
          /* @__PURE__ */ jsxs19("div", { className: "flex items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsx21("span", { className: "text-xs font-medium text-(--ui-text-primary)", children: "Audit Service & AVC Visibility" }),
            auditObs ? /* @__PURE__ */ jsx21(
              AvailabilityBadge,
              {
                availability: auditObs.availability,
                reason: auditObs.availability_reason
              }
            ) : null
          ] }),
          /* @__PURE__ */ jsxs19("div", { className: "text-xs text-(--ui-text-secondary)", children: [
            "auditd.service:",
            " ",
            /* @__PURE__ */ jsx21("span", { className: "font-mono", children: asStr(audit?.audit_service_active_state) ?? "unknown" }),
            " ",
            "(",
            asStr(audit?.audit_service_availability) ?? "unknown",
            ")"
          ] }),
          /* @__PURE__ */ jsxs19("div", { className: "text-xs text-(--ui-text-secondary)", children: [
            "AVC Record Count:",
            " ",
            /* @__PURE__ */ jsx21("span", { className: "font-mono", children: avcCount !== null ? String(avcCount) : "Unavailable (permission-limited \u2014 not zero)" })
          ] }),
          /* @__PURE__ */ jsx21("p", { className: "text-xs text-(--ui-text-tertiary)", children: auditObs?.availability_reason ?? "Audit logs require privileged access; unprivileged mode never infers zero AVC events." })
        ] }),
        /* @__PURE__ */ jsxs19("div", { className: "fi-card flex flex-col gap-2 p-4", children: [
          /* @__PURE__ */ jsxs19("div", { className: "flex items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsx21("span", { className: "text-xs font-medium text-(--fi-text-primary)", children: "Journal Scope Policy" }),
            /* @__PURE__ */ jsxs19(Badge6, { variant: "default", children: [
              "FI_JOURNAL_SCOPE=",
              journalScope
            ] })
          ] }),
          /* @__PURE__ */ jsxs19("div", { className: "text-xs text-(--ui-text-secondary)", children: [
            "System journal:",
            " ",
            journalProbe?.probe?.system_journal_policy_disabled !== false ? "Disabled by policy (user_only)" : journalProbe?.probe?.system_journal_readable ? "Readable" : "Unavailable"
          ] }),
          /* @__PURE__ */ jsxs19("div", { className: "text-xs text-(--ui-text-secondary)", children: [
            "User journal:",
            " ",
            journalProbe?.probe?.user_journal_readable === true ? "Readable" : journalProbe?.probe?.user_journal_readable === false ? "Unavailable" : "Not probed yet",
            dataThreshold !== null ? ` \xB7 Payload cap: ${dataThreshold} bytes` : ""
          ] }),
          /* @__PURE__ */ jsx21("p", { className: "text-xs text-(--ui-text-tertiary)", children: "Strict least-privilege policy enforced inside fi-daemon; no privileged log escalation." })
        ] })
      ] })
    ] }),
    /* @__PURE__ */ jsxs19("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2", children: [
      /* @__PURE__ */ jsxs19("section", { "aria-label": "Kernel security posture", className: "fi-card flex flex-col gap-2 p-4", children: [
        /* @__PURE__ */ jsxs19("div", { className: "flex items-center justify-between gap-2", children: [
          /* @__PURE__ */ jsx21("span", { className: "fi-section-title", children: "Kernel Security Posture" }),
          kernelObs ? /* @__PURE__ */ jsx21(AvailabilityBadge, { availability: kernelObs.availability }) : null
        ] }),
        kernel ? /* @__PURE__ */ jsxs19("div", { className: "flex flex-col gap-1 text-xs text-(--ui-text-secondary)", children: [
          /* @__PURE__ */ jsxs19("span", { children: [
            "Lockdown mode: ",
            asStr(kernel.lockdown_mode) ?? "Unavailable"
          ] }),
          /* @__PURE__ */ jsxs19("span", { className: "font-mono", children: [
            "kptr_restrict=",
            asNum(kernel.kptr_restrict) ?? "?",
            " \xB7 yama.ptrace_scope=",
            asNum(kernel.yama_ptrace_scope) ?? "?",
            " \xB7 unprivileged_bpf_disabled=",
            asNum(kernel.unprivileged_bpf_disabled) ?? "?"
          ] }),
          /* @__PURE__ */ jsxs19("span", { children: [
            "Security mounts: ",
            asStrList(kernel.security_mounts).join(", ") || "None detected"
          ] })
        ] }) : /* @__PURE__ */ jsx21("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Kernel security posture unavailable." })
      ] }),
      /* @__PURE__ */ jsxs19("section", { "aria-label": "Listener exposure summary", className: "fi-card flex flex-col gap-2 p-4", children: [
        /* @__PURE__ */ jsxs19("div", { className: "flex items-center justify-between gap-2", children: [
          /* @__PURE__ */ jsx21("span", { className: "fi-section-title", children: "Listening Socket Summary" }),
          /* @__PURE__ */ jsx21(ActionButton, { intent: "secondary", size: "sm", onClick: onOpenNetwork, children: "Inspect in Network" })
        ] }),
        lsum ? /* @__PURE__ */ jsxs19("div", { className: "grid grid-cols-2 gap-1.5 text-xs tabular-nums text-(--ui-text-secondary)", children: [
          /* @__PURE__ */ jsxs19("span", { children: [
            "Total listeners: ",
            asNum(lsum.total_listeners) ?? "?"
          ] }),
          /* @__PURE__ */ jsxs19("span", { children: [
            "Known expected: ",
            asNum(lsum.known_expected_count) ?? "?"
          ] }),
          /* @__PURE__ */ jsxs19("span", { children: [
            "Loopback only: ",
            asNum(lsum.loopback_only_count) ?? "?"
          ] }),
          /* @__PURE__ */ jsxs19("span", { children: [
            "Unidentified wildcard: ",
            asNum(lsum.unidentified_wildcard_count) ?? "?"
          ] }),
          /* @__PURE__ */ jsxs19("span", { className: "col-span-2 text-(--ui-text-tertiary)", children: [
            "Permission-limited attribution (other UIDs):",
            " ",
            asNum(lsum.permission_limited_attribution_count) ?? "?"
          ] })
        ] }) : /* @__PURE__ */ jsx21("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Listener exposure summary unavailable." })
      ] })
    ] })
  ] });
}

// src/views/domains/ServicesView.tsx
import { Badge as Badge7 } from "@hermes/plugin-sdk";
import { Fragment as Fragment5, jsx as jsx22, jsxs as jsxs20 } from "react/jsx-runtime";
function ManagerCard({
  title,
  subtitle,
  obs,
  extraLine
}) {
  const val = asObj(obs?.value);
  const failedCount = asNum(val?.failed_count);
  return /* @__PURE__ */ jsxs20("section", { "aria-label": title, className: "fi-card flex flex-col gap-3 p-4", children: [
    /* @__PURE__ */ jsxs20("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
      /* @__PURE__ */ jsxs20("div", { className: "flex flex-col gap-0.5", children: [
        /* @__PURE__ */ jsx22("span", { className: "text-sm font-medium text-(--ui-text-primary)", children: title }),
        /* @__PURE__ */ jsx22("span", { className: "text-xs text-(--ui-text-tertiary)", children: subtitle })
      ] }),
      obs ? /* @__PURE__ */ jsx22(AvailabilityBadge, { availability: obs.availability, reason: obs.availability_reason }) : /* @__PURE__ */ jsx22(AvailabilityBadge, { availability: "unknown" })
    ] }),
    val ? /* @__PURE__ */ jsxs20(Fragment5, { children: [
      /* @__PURE__ */ jsxs20("div", { className: "grid grid-cols-2 gap-2 sm:grid-cols-3", children: [
        /* @__PURE__ */ jsx22(MetricCard, { label: "Manager State", value: asStr(val.manager_state) ?? "unknown", mono: true }),
        /* @__PURE__ */ jsx22(
          MetricCard,
          {
            label: "Running Units",
            value: asNum(val.running_count) !== null ? String(asNum(val.running_count)) : "Unavailable"
          }
        ),
        /* @__PURE__ */ jsx22(
          MetricCard,
          {
            label: "Failed Units",
            value: failedCount !== null ? String(failedCount) : "Unavailable"
          }
        ),
        /* @__PURE__ */ jsx22(
          MetricCard,
          {
            label: "Loaded Units",
            value: asNum(val.loaded_count) !== null ? String(asNum(val.loaded_count)) : "Unavailable"
          }
        ),
        /* @__PURE__ */ jsx22(
          MetricCard,
          {
            label: "Active Units",
            value: asNum(val.active_count) !== null ? String(asNum(val.active_count)) : "Unavailable"
          }
        ),
        /* @__PURE__ */ jsx22(
          MetricCard,
          {
            label: "Service Units",
            value: asNum(val.service_count) !== null ? String(asNum(val.service_count)) : "Unavailable"
          }
        )
      ] }),
      extraLine ? /* @__PURE__ */ jsx22("div", { className: "text-xs text-(--ui-text-secondary)", children: extraLine }) : null
    ] }) : /* @__PURE__ */ jsx22("span", { className: "text-xs text-(--ui-text-tertiary)", children: obs?.availability_reason ?? "Manager summary unavailable." })
  ] });
}
function ServicesView({ observations, systemdProbe }) {
  const sysObs = findObservation(observations, "systemd_manager:system");
  const usrObs = findObservation(observations, "systemd_manager:user");
  const attrObs = findObservation(observations, "process_attribution");
  const failedUnitObs = filterObservationsByPrefix(observations, "systemd_failed_unit:");
  if (observations.length === 0 && !systemdProbe) {
    return /* @__PURE__ */ jsx22(
      StateBanner,
      {
        kind: "empty",
        title: "No services observations available",
        message: "System and user systemd manager telemetry has not been reported yet."
      }
    );
  }
  const hermesSummary = systemdProbe?.hermes_gateway_active_state ? `hermes-gateway.service: ${systemdProbe.hermes_gateway_active_state} (${systemdProbe.hermes_gateway_sub_state ?? "unknown"})` : null;
  return /* @__PURE__ */ jsxs20("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs20("div", { className: "grid grid-cols-1 gap-3 lg:grid-cols-2", children: [
      /* @__PURE__ */ jsx22(
        ManagerCard,
        {
          title: "System Service Manager",
          subtitle: "systemd --system (host services; read-only visibility)",
          obs: sysObs
        }
      ),
      /* @__PURE__ */ jsx22(
        ManagerCard,
        {
          title: "Current User Service Manager",
          subtitle: "systemd --user (current UID session only; other users never inspected)",
          obs: usrObs,
          extraLine: hermesSummary
        }
      )
    ] }),
    /* @__PURE__ */ jsxs20("section", { "aria-label": "Failed systemd units", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs20("h3", { className: "fi-section-title", children: [
        "Failed Units (",
        failedUnitObs.length,
        ")"
      ] }),
      failedUnitObs.length === 0 ? /* @__PURE__ */ jsx22(
        StateBanner,
        {
          kind: "empty",
          title: "No failed system or user units",
          message: "Both system and current-user systemd managers report zero failed units. Service controls are disabled in strictly read-only M1."
        }
      ) : /* @__PURE__ */ jsx22("div", { className: "flex flex-col gap-2", children: failedUnitObs.map((obs) => {
        const u = asObj(obs.value);
        const name = asStr(u?.name) ?? obs.feature;
        const scope = asStr(u?.scope) ?? "unknown";
        return /* @__PURE__ */ jsxs20(
          "div",
          {
            className: "fi-card flex flex-wrap items-center justify-between gap-2 p-3.5",
            children: [
              /* @__PURE__ */ jsxs20("div", { className: "flex flex-col gap-0.5", children: [
                /* @__PURE__ */ jsxs20("div", { className: "flex items-center gap-2", children: [
                  /* @__PURE__ */ jsx22("span", { className: "font-mono text-xs font-semibold text-(--ui-text-primary)", children: name }),
                  /* @__PURE__ */ jsx22(Badge7, { variant: "default", children: scope }),
                  /* @__PURE__ */ jsxs20(Badge7, { variant: "default", children: [
                    asStr(u?.active_state) ?? "failed",
                    "/",
                    asStr(u?.sub_state) ?? "failed"
                  ] })
                ] }),
                asStr(u?.description) ? /* @__PURE__ */ jsx22("span", { className: "text-xs text-(--ui-text-secondary)", children: asStr(u?.description) }) : null
              ] }),
              /* @__PURE__ */ jsx22("span", { className: "font-mono text-xs text-(--ui-text-tertiary)", children: obs.provenance })
            ]
          },
          obs.observation_id
        );
      }) })
    ] }),
    attrObs && attrObs.availability === "permission_limited" ? /* @__PURE__ */ jsx22(
      StateBanner,
      {
        kind: "permission_limited",
        title: "Other-UID service process attribution is permission-limited",
        message: attrObs.availability_reason ?? "Unprivileged mode reads unit state safely without escalating to inspect other users\u2019 private process state."
      }
    ) : null
  ] });
}

// src/views/domains/StorageView.tsx
import { Badge as Badge8 } from "@hermes/plugin-sdk";
import { jsx as jsx23, jsxs as jsxs21 } from "react/jsx-runtime";
function toNvmeSeverity(classification) {
  if (classification === "healthy" || classification === "attention" || classification === "warning" || classification === "critical") {
    return classification;
  }
  return "unknown";
}
function StorageView({ observations }) {
  const mountObsList = filterObservationsByPrefix(observations, "mount_usage:");
  const nvmeObsList = filterObservationsByPrefix(observations, "nvme_smart:");
  const nvmeCapFallback = findObservation(observations, "nvme_smart");
  const snapperObs = findObservation(observations, "snapper_snapshots");
  const btrfsObs = findObservation(observations, "btrfs_chunk_detail");
  if (observations.length === 0) {
    return /* @__PURE__ */ jsx23(
      StateBanner,
      {
        kind: "empty",
        title: "No storage observations available",
        message: "Storage capacity and NVMe SMART telemetry has not been reported by fi-daemon yet."
      }
    );
  }
  const snapperVal = asObj(snapperObs?.value);
  const snapperConfigs = asArr(snapperVal?.configs).map(asObj).filter((c) => c !== null);
  return /* @__PURE__ */ jsxs21("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs21("section", { "aria-label": "Physical NVMe drive health", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsx23("h3", { className: "fi-section-title", children: "Physical NVMe Health (UDisks2 Read-Only SMART)" }),
      nvmeObsList.length > 0 ? /* @__PURE__ */ jsx23("div", { className: "flex flex-col gap-3", children: nvmeObsList.map((obs) => {
        const val = asObj(obs.value);
        const smart = asObj(val?.smart);
        const health = asObj(val?.health);
        const model = asStr(val?.model) ?? obs.feature.slice("nvme_smart:".length);
        const cls = asStr(health?.classification);
        const warnings = asStrList(smart?.critical_warnings);
        const mediaErrors = asNum(smart?.media_errors);
        const healthNotes = asStrList(health?.notes);
        return /* @__PURE__ */ jsxs21("div", { className: "fi-card flex flex-col gap-3.5 p-4", children: [
          /* @__PURE__ */ jsxs21("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs21("div", { className: "flex flex-wrap items-center gap-2", children: [
              /* @__PURE__ */ jsx23("span", { className: "text-sm font-medium text-(--ui-text-primary)", children: model }),
              /* @__PURE__ */ jsx23(SeverityBadge, { severity: toNvmeSeverity(cls) })
            ] }),
            /* @__PURE__ */ jsx23(
              AvailabilityBadge,
              {
                availability: obs.availability,
                reason: obs.availability_reason
              }
            )
          ] }),
          /* @__PURE__ */ jsxs21("div", { className: "grid grid-cols-2 gap-2.5 sm:grid-cols-4", children: [
            /* @__PURE__ */ jsx23(
              MetricCard,
              {
                label: "Temperature",
                value: formatTempC(smart?.temperature_c),
                subtext: asNum(smart?.warning_temp_c) !== null ? `Warn >= ${formatTempC(smart?.warning_temp_c)}` : null
              }
            ),
            /* @__PURE__ */ jsx23(
              MetricCard,
              {
                label: "Estimated Wear",
                value: asNum(smart?.percent_used) !== null ? `${asNum(smart?.percent_used)}% used` : "Unavailable"
              }
            ),
            /* @__PURE__ */ jsx23(
              MetricCard,
              {
                label: "Available Spare",
                value: asNum(smart?.available_spare_percent) !== null ? `${asNum(smart?.available_spare_percent)}%` : "Unavailable",
                subtext: asNum(smart?.spare_threshold_percent) !== null ? `Threshold: ${asNum(smart?.spare_threshold_percent)}%` : null
              }
            ),
            /* @__PURE__ */ jsx23(
              MetricCard,
              {
                label: "Media Errors",
                value: mediaErrors !== null ? String(mediaErrors) : "Unavailable",
                subtext: mediaErrors !== null && mediaErrors > 0 && cls === "attention" ? "Historical counter only (not critical alone)" : `Critical flags: ${warnings.length === 0 ? "None" : warnings.join(", ")}`
              }
            )
          ] }),
          /* @__PURE__ */ jsxs21("div", { className: "flex flex-wrap items-center gap-3 font-mono text-xs text-(--ui-text-tertiary)", children: [
            /* @__PURE__ */ jsxs21("span", { children: [
              "Power-on hours:",
              " ",
              asNum(smart?.power_on_hours) !== null ? asNum(smart?.power_on_hours) : "Unavailable"
            ] }),
            /* @__PURE__ */ jsx23("span", { children: "\xB7" }),
            /* @__PURE__ */ jsxs21("span", { children: [
              "Read: ",
              formatBytes(asNum(smart?.total_data_read_bytes))
            ] }),
            /* @__PURE__ */ jsx23("span", { children: "\xB7" }),
            /* @__PURE__ */ jsxs21("span", { children: [
              "Written: ",
              formatBytes(asNum(smart?.total_data_written_bytes))
            ] })
          ] }),
          healthNotes.length > 0 ? /* @__PURE__ */ jsx23("p", { className: "text-xs text-(--ui-text-secondary)", children: healthNotes.join(" \xB7 ") }) : null
        ] }, obs.observation_id);
      }) }) : /* @__PURE__ */ jsx23(
        StateBanner,
        {
          kind: "empty",
          title: "NVMe SMART telemetry unavailable",
          message: nvmeCapFallback?.availability_reason ?? "No UDisks2 NVMe controller objects detected or SMART unavailable."
        }
      )
    ] }),
    /* @__PURE__ */ jsxs21("section", { "aria-label": "Filesystem capacity and mounts", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs21("h3", { className: "fi-section-title", children: [
        "Filesystem Mounts (",
        mountObsList.length,
        ")"
      ] }),
      mountObsList.length > 0 ? /* @__PURE__ */ jsx23("div", { className: "flex flex-col gap-2.5", children: mountObsList.map((obs) => {
        const m = asObj(obs.value);
        const mp = asStr(m?.mountpoint) ?? obs.feature.slice("mount_usage:".length);
        const fstype = asStr(m?.fstype) ?? "unknown";
        const device = asStr(m?.device) ?? "unknown";
        const usedPct = asNum(m?.used_percent);
        const usedBytes = asNum(m?.used_bytes);
        const totalBytes = asNum(m?.total_bytes);
        const availBytes = asNum(m?.available_bytes);
        return /* @__PURE__ */ jsxs21("div", { className: "fi-card flex flex-col gap-2 p-4", children: [
          /* @__PURE__ */ jsxs21("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs21("div", { className: "flex items-center gap-2", children: [
              /* @__PURE__ */ jsx23("span", { className: "font-mono text-xs font-semibold text-(--ui-text-primary)", children: mp }),
              /* @__PURE__ */ jsx23(Badge8, { variant: "default", children: fstype })
            ] }),
            /* @__PURE__ */ jsx23("span", { className: "font-mono text-xs text-(--ui-text-tertiary)", children: device })
          ] }),
          usedPct !== null ? /* @__PURE__ */ jsx23(
            ProgressBar,
            {
              label: `${formatBytes(usedBytes)} used of ${formatBytes(totalBytes)}`,
              value: usedPct,
              valueText: `${usedPct.toFixed(1)}% (${formatBytes(availBytes)} free)`
            }
          ) : /* @__PURE__ */ jsx23("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Capacity unavailable" })
        ] }, obs.observation_id);
      }) }) : /* @__PURE__ */ jsx23(
        StateBanner,
        {
          kind: "empty",
          title: "No persistent filesystem mounts reported",
          message: "Mount usage telemetry is currently unavailable."
        }
      )
    ] }),
    /* @__PURE__ */ jsxs21("section", { "aria-label": "Snapshot and Btrfs visibility", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsx23("h3", { className: "fi-section-title", children: "Snapshot & Btrfs Visibility" }),
      /* @__PURE__ */ jsxs21("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2", children: [
        /* @__PURE__ */ jsxs21("div", { className: "fi-card flex flex-col gap-2 p-4", children: [
          /* @__PURE__ */ jsxs21("div", { className: "flex items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsx23("span", { className: "text-xs font-medium text-(--ui-text-primary)", children: "Snapper Snapshots" }),
            snapperObs ? /* @__PURE__ */ jsx23(
              AvailabilityBadge,
              {
                availability: snapperObs.availability,
                reason: snapperObs.availability_reason
              }
            ) : null
          ] }),
          snapperConfigs.length > 0 ? /* @__PURE__ */ jsxs21("div", { className: "text-xs text-(--ui-text-secondary)", children: [
            "Configs:",
            " ",
            snapperConfigs.map((c) => `${asStr(c.config_name) ?? "?"} -> ${asStr(c.subvolume) ?? "?"}`).join(", ")
          ] }) : null,
          /* @__PURE__ */ jsx23("div", { className: "text-xs text-(--ui-text-tertiary)", children: snapperObs?.availability === "permission_limited" ? "Snapshot count: Unavailable (permission-limited \u2014 not zero)." : snapperObs?.availability_reason ?? "Snapshot status reported by org.opensuse.Snapper." })
        ] }),
        btrfsObs ? /* @__PURE__ */ jsxs21("div", { className: "fi-card flex flex-col gap-2 p-4", children: [
          /* @__PURE__ */ jsxs21("div", { className: "flex items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsx23("span", { className: "text-xs font-medium text-(--ui-text-primary)", children: "Btrfs Chunk Allocation" }),
            /* @__PURE__ */ jsx23(
              AvailabilityBadge,
              {
                availability: btrfsObs.availability,
                reason: btrfsObs.availability_reason
              }
            )
          ] }),
          /* @__PURE__ */ jsx23("div", { className: "text-xs text-(--ui-text-tertiary)", children: btrfsObs.availability_reason ?? "Detailed Btrfs chunk allocation requires privileged root ioctl." })
        ] }) : null
      ] })
    ] })
  ] });
}

// src/views/DomainsView.tsx
import { Fragment as Fragment6, jsx as jsx24, jsxs as jsxs22 } from "react/jsx-runtime";
function renderDomainError(error, onRetry) {
  if (error instanceof ApiClientError && error.kind === "daemon_offline") {
    return /* @__PURE__ */ jsx24(
      StateBanner,
      {
        kind: "daemon_offline",
        title: "Fedora Intelligence daemon is unreachable",
        message: "Unable to fetch live domain telemetry from fi-daemon.service.",
        actionLabel: "Retry",
        onAction: onRetry
      }
    );
  }
  return /* @__PURE__ */ jsx24(
    StateBanner,
    {
      kind: "error",
      title: "Failed loading domain telemetry",
      message: error instanceof Error ? error.message : String(error),
      actionLabel: "Retry",
      onAction: onRetry
    }
  );
}
function DomainsView({
  ctx,
  selectedDomain,
  systemHealth,
  overview,
  capabilitiesFreshness,
  onSelectDomain,
  onBackToOverview
}) {
  const domainHealthQuery = useDomainHealthQuery(ctx, selectedDomain, true);
  const domainObsQuery = useDomainObservationsQuery(ctx, selectedDomain, 100, true);
  const journalProbeQuery = useJournalProbeQuery(ctx, selectedDomain === "security");
  const assessment = domainHealthQuery.data?.assessment ?? systemHealth?.domains[selectedDomain];
  const observations = domainObsQuery.data?.items ?? [];
  const collectorInfo = capabilitiesFreshness?.collectors.find((c) => c.collector === selectedDomain);
  const error = domainHealthQuery.error ?? domainObsQuery.error ?? null;
  const isInitialLoading = domainHealthQuery.isPending && domainObsQuery.isPending && !assessment && observations.length === 0;
  const handleRetry = () => {
    void domainHealthQuery.refetch();
    void domainObsQuery.refetch();
    if (selectedDomain === "security") {
      void journalProbeQuery.refetch();
    }
  };
  return /* @__PURE__ */ jsxs22("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsx24("nav", { "aria-label": "Select intelligence domain", children: /* @__PURE__ */ jsx24("div", { role: "tablist", "aria-label": "Intelligence domains", className: "fi-tabbar", children: ALL_DOMAINS.map((dom) => {
      const meta = DOMAIN_META[dom];
      const active = selectedDomain === dom;
      const domSeverity = systemHealth?.domains[dom]?.severity ?? "unknown";
      const sevMeta = getSeverityMeta(domSeverity);
      return /* @__PURE__ */ jsxs22(
        "button",
        {
          type: "button",
          role: "tab",
          id: `fi-domain-tab-${dom}`,
          "aria-selected": active,
          "aria-controls": `fi-domain-panel-${dom}`,
          onClick: () => onSelectDomain(dom),
          className: "fi-tab",
          children: [
            /* @__PURE__ */ jsx24(StatusDot7, { tone: sevMeta.tone }),
            /* @__PURE__ */ jsx24(DomainIcon, { domain: dom, size: 13 }),
            /* @__PURE__ */ jsx24("span", { children: meta.label })
          ]
        },
        dom
      );
    }) }) }),
    /* @__PURE__ */ jsxs22(
      "div",
      {
        role: "tabpanel",
        id: `fi-domain-panel-${selectedDomain}`,
        "aria-labelledby": `fi-domain-tab-${selectedDomain}`,
        className: "flex flex-col gap-4",
        children: [
          error ? renderDomainError(error, handleRetry) : null,
          isInitialLoading ? /* @__PURE__ */ jsx24(
            StateBanner,
            {
              kind: "loading",
              title: `Loading ${DOMAIN_META[selectedDomain].label} intelligence...`,
              message: "Fetching cached domain health assessment and normalized observations."
            }
          ) : /* @__PURE__ */ jsxs22(Fragment6, { children: [
            /* @__PURE__ */ jsx24(
              DomainHeader,
              {
                domain: selectedDomain,
                assessment,
                collectorInfo,
                onBackToOverview
              }
            ),
            assessment?.stale || collectorInfo?.freshness?.stale ? /* @__PURE__ */ jsx24(
              StateBanner,
              {
                kind: "stale",
                title: `${DOMAIN_META[selectedDomain].label} telemetry is stale`,
                message: "Last successful collection exceeded the configured freshness window."
              }
            ) : null,
            selectedDomain === "hardware" ? /* @__PURE__ */ jsx24(HardwareView, { observations, hostMetrics: overview?.host_metrics ?? null }) : selectedDomain === "power" ? /* @__PURE__ */ jsx24(PowerView, { observations }) : selectedDomain === "storage" ? /* @__PURE__ */ jsx24(StorageView, { observations }) : selectedDomain === "network" ? /* @__PURE__ */ jsx24(NetworkView, { observations }) : selectedDomain === "security" ? /* @__PURE__ */ jsx24(
              SecurityView,
              {
                observations,
                journalProbe: journalProbeQuery.data,
                onOpenNetwork: () => onSelectDomain("network")
              }
            ) : /* @__PURE__ */ jsx24(
              ServicesView,
              {
                observations,
                systemdProbe: overview?.systemd_probe ?? null
              }
            ),
            observations.length > 0 ? /* @__PURE__ */ jsxs22("details", { className: "fi-card p-4", children: [
              /* @__PURE__ */ jsxs22("summary", { className: "cursor-pointer text-xs font-medium text-(--fi-text-secondary) hover:text-(--fi-text-primary)", children: [
                "Underlying Normalized Observations (",
                observations.length,
                ")"
              ] }),
              /* @__PURE__ */ jsx24("div", { className: "mt-3 flex flex-col gap-2", children: observations.map((obs) => /* @__PURE__ */ jsx24(ObservationCard, { observation: obs }, obs.observation_id)) })
            ] }) : null
          ] })
        ]
      }
    )
  ] });
}

// src/views/IncidentsView.tsx
import { Badge as Badge11 } from "@hermes/plugin-sdk";
import { useMemo as useMemo3, useState as useState2 } from "react";

// src/components/IncidentCard.tsx
import { Badge as Badge9 } from "@hermes/plugin-sdk";
import { jsx as jsx25, jsxs as jsxs23 } from "react/jsx-runtime";
function formatIncidentStatusLabel(status) {
  switch (status) {
    case "active":
      return "Active";
    case "acknowledged":
      return "Acknowledged";
    case "resolved":
      return "Resolved";
  }
}
function IncidentCard({ incident, selected, onSelect }) {
  const domainMeta = DOMAIN_META[incident.domain];
  const sevVars = SEVERITY_CSS_VARS[incident.severity];
  return /* @__PURE__ */ jsxs23(
    "button",
    {
      type: "button",
      "aria-pressed": selected,
      onClick: () => onSelect(incident.incident_id),
      className: "fi-row-item",
      style: {
        borderLeftColor: selected ? "var(--fi-accent)" : sevVars.color
      },
      children: [
        /* @__PURE__ */ jsxs23("div", { className: "flex flex-wrap items-start justify-between gap-2", children: [
          /* @__PURE__ */ jsxs23("div", { className: "flex flex-wrap items-center gap-2", children: [
            /* @__PURE__ */ jsx25(SeverityBadge, { severity: incident.severity }),
            /* @__PURE__ */ jsx25(Badge9, { variant: "default", children: formatIncidentStatusLabel(incident.status) }),
            /* @__PURE__ */ jsxs23("span", { className: "fi-pill", children: [
              /* @__PURE__ */ jsx25(DomainIcon, { domain: incident.domain, size: 11 }),
              /* @__PURE__ */ jsx25("span", { children: domainMeta.label })
            ] })
          ] }),
          /* @__PURE__ */ jsxs23("span", { className: "font-mono text-[11px] tabular-nums text-(--fi-text-muted)", children: [
            "Seen ",
            incident.occurrence_count,
            "x \xB7 ",
            incident.observation_ids.length,
            " obs"
          ] })
        ] }),
        /* @__PURE__ */ jsx25("div", { className: "fi-break text-xs font-semibold text-(--fi-text-primary)", children: incident.title }),
        /* @__PURE__ */ jsx25("p", { className: "fi-break text-xs leading-relaxed text-(--fi-text-secondary)", children: incident.explanation }),
        /* @__PURE__ */ jsxs23("div", { className: "flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-(--fi-text-muted)", children: [
          /* @__PURE__ */ jsxs23("span", { children: [
            "First: ",
            formatTimestampShort(incident.first_seen_at),
            " \xB7 Last:",
            " ",
            formatTimestampShort(incident.last_seen_at)
          ] }),
          /* @__PURE__ */ jsx25("span", { className: "fi-break", children: incident.correlation_key ? `corr=${incident.correlation_key}` : `fp=${incident.fingerprint.slice(0, 12)}` })
        ] })
      ]
    }
  );
}

// src/components/IncidentDetail.tsx
import { Badge as Badge10 } from "@hermes/plugin-sdk";
import { Fragment as Fragment7, jsx as jsx26, jsxs as jsxs24 } from "react/jsx-runtime";
function IncidentDetail({
  incidentId,
  incident,
  domainAssessment,
  isLoading,
  error,
  onClose,
  onOpenDomain,
  onOpenObservation
}) {
  if (error instanceof ApiClientError && error.kind === "not_found") {
    return /* @__PURE__ */ jsx26(DetailDrawer, { title: "Incident Not Found", subtitle: incidentId, onClose, children: /* @__PURE__ */ jsx26(
      StateBanner,
      {
        kind: "empty",
        title: "Incident record is unavailable",
        message: `Incident '${incidentId}' was not found in fi-daemon storage (it may have been pruned or expired).`
      }
    ) });
  }
  if (error && !incident) {
    const isOffline = error instanceof ApiClientError && error.kind === "daemon_offline";
    return /* @__PURE__ */ jsx26(DetailDrawer, { title: "Incident Unavailable", subtitle: incidentId, onClose, children: /* @__PURE__ */ jsx26(
      StateBanner,
      {
        kind: isOffline ? "daemon_offline" : "error",
        title: isOffline ? "Fedora Intelligence daemon is unreachable" : "Failed loading incident detail",
        message: error instanceof Error ? error.message : String(error)
      }
    ) });
  }
  if (isLoading && !incident) {
    return /* @__PURE__ */ jsx26(DetailDrawer, { title: "Loading incident...", subtitle: incidentId, onClose, children: /* @__PURE__ */ jsx26(
      StateBanner,
      {
        kind: "loading",
        title: "Loading incident record...",
        message: "Fetching incident lifecycle state and provenance from fi-daemon."
      }
    ) });
  }
  if (!incident) {
    return /* @__PURE__ */ jsx26(DetailDrawer, { title: "Incident Not Found", subtitle: incidentId, onClose, children: /* @__PURE__ */ jsx26(
      StateBanner,
      {
        kind: "empty",
        title: "No incident data available",
        message: `Unable to display incident '${incidentId}'.`
      }
    ) });
  }
  const domainMeta = DOMAIN_META[incident.domain];
  return /* @__PURE__ */ jsxs24(
    DetailDrawer,
    {
      title: incident.title,
      subtitle: `ID: ${incident.incident_id} \xB7 Rule: ${incident.rule_id}`,
      badges: /* @__PURE__ */ jsxs24(Fragment7, { children: [
        /* @__PURE__ */ jsx26(SeverityBadge, { severity: incident.severity }),
        /* @__PURE__ */ jsx26(Badge10, { variant: "default", children: formatIncidentStatusLabel(incident.status) }),
        /* @__PURE__ */ jsxs24(Badge10, { variant: "default", children: [
          domainMeta.glyph,
          " ",
          domainMeta.label
        ] })
      ] }),
      onClose,
      children: [
        /* @__PURE__ */ jsx26("p", { className: "text-xs text-(--ui-text-primary)", children: incident.explanation }),
        /* @__PURE__ */ jsxs24("div", { className: "grid grid-cols-2 gap-2.5 sm:grid-cols-4", children: [
          /* @__PURE__ */ jsx26(MetricCard, { label: "Lifecycle Status", value: formatIncidentStatusLabel(incident.status) }),
          /* @__PURE__ */ jsx26(MetricCard, { label: "Occurrences", value: `${incident.occurrence_count}x` }),
          /* @__PURE__ */ jsx26(MetricCard, { label: "Healthy Streak", value: String(incident.healthy_streak) }),
          /* @__PURE__ */ jsx26(MetricCard, { label: "Confidence", value: incident.confidence, mono: true })
        ] }),
        /* @__PURE__ */ jsxs24("div", { className: "fi-card-inset grid grid-cols-1 gap-3 p-3 text-xs sm:grid-cols-2", children: [
          /* @__PURE__ */ jsxs24("div", { className: "flex flex-col gap-1", children: [
            /* @__PURE__ */ jsx26("span", { className: "fi-section-title", children: "Lifecycle Timestamps" }),
            /* @__PURE__ */ jsxs24("span", { className: "font-mono text-(--fi-text-secondary)", children: [
              "First seen: ",
              formatTimestampShort(incident.first_seen_at)
            ] }),
            /* @__PURE__ */ jsxs24("span", { className: "font-mono text-(--fi-text-secondary)", children: [
              "Last seen: ",
              formatTimestampShort(incident.last_seen_at)
            ] }),
            /* @__PURE__ */ jsxs24("span", { className: "font-mono text-(--fi-text-secondary)", children: [
              "Last evaluated: ",
              formatTimestampShort(incident.last_evaluated_at)
            ] }),
            incident.resolved_at ? /* @__PURE__ */ jsxs24("span", { className: "font-mono text-(--fi-text-secondary)", children: [
              "Resolved: ",
              formatTimestampShort(incident.resolved_at)
            ] }) : null
          ] }),
          /* @__PURE__ */ jsxs24("div", { className: "flex flex-col gap-1", children: [
            /* @__PURE__ */ jsx26("span", { className: "fi-section-title", children: "Correlation & Provenance" }),
            /* @__PURE__ */ jsxs24("span", { className: "fi-break font-mono text-(--fi-text-secondary)", children: [
              "Fingerprint: ",
              incident.fingerprint
            ] }),
            /* @__PURE__ */ jsxs24("span", { className: "fi-break font-mono text-(--fi-text-secondary)", children: [
              "Correlation: ",
              incident.correlation_key ?? "None"
            ] }),
            /* @__PURE__ */ jsxs24("span", { className: "fi-break font-mono text-(--fi-text-secondary)", children: [
              "Provenance: ",
              incident.provenance
            ] })
          ] })
        ] }),
        domainAssessment ? /* @__PURE__ */ jsxs24("div", { className: "flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3 text-xs", children: [
          /* @__PURE__ */ jsxs24("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs24("div", { className: "flex items-center gap-2", children: [
              /* @__PURE__ */ jsxs24("span", { className: "font-medium text-(--ui-text-primary)", children: [
                domainMeta.label,
                " Domain Context"
              ] }),
              /* @__PURE__ */ jsx26(SeverityBadge, { severity: domainAssessment.severity })
            ] }),
            /* @__PURE__ */ jsxs24(ActionButton, { intent: "secondary", size: "sm", onClick: () => onOpenDomain(incident.domain), children: [
              "Open ",
              domainMeta.label,
              " Domain"
            ] })
          ] }),
          /* @__PURE__ */ jsx26("p", { className: "text-(--ui-text-secondary)", children: domainAssessment.summary }),
          domainAssessment.data_quality_notes.length > 0 ? /* @__PURE__ */ jsx26("ul", { className: "list-disc pl-4 text-(--ui-text-tertiary)", children: domainAssessment.data_quality_notes.map((note) => /* @__PURE__ */ jsx26("li", { children: note }, note)) }) : null
        ] }) : null,
        /* @__PURE__ */ jsxs24("div", { className: "flex flex-col gap-2", children: [
          /* @__PURE__ */ jsxs24("span", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: [
            "Linked Observations (",
            incident.observation_ids.length,
            ")"
          ] }),
          incident.observation_ids.length === 0 ? /* @__PURE__ */ jsx26("span", { className: "text-xs text-(--ui-text-tertiary)", children: "No observation IDs linked to this incident record." }) : /* @__PURE__ */ jsx26("div", { className: "flex flex-wrap gap-1.5", children: incident.observation_ids.map((obsId) => /* @__PURE__ */ jsx26(
            "button",
            {
              type: "button",
              onClick: () => onOpenObservation(obsId, incident.domain),
              className: "rounded-md border border-(--ui-border) px-2.5 py-1 font-mono text-xs text-(--ui-text-secondary) transition-colors hover:border-(--ui-text-primary) hover:text-(--ui-text-primary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)",
              children: obsId
            },
            obsId
          )) })
        ] }),
        /* @__PURE__ */ jsx26("p", { className: "text-xs text-(--ui-text-tertiary)", children: "Read-only view: incident lifecycle transitions are managed solely by the deterministic M1-C3 IncidentEngine inside fi-daemon." })
      ]
    }
  );
}

// src/components/IncidentFilters.tsx
import { jsx as jsx27, jsxs as jsxs25 } from "react/jsx-runtime";
var INCIDENT_LIMITS = [25, 50, 100, 200];
function IncidentFilters({
  mode,
  domain,
  severity,
  status,
  limit,
  searchText,
  onModeChange,
  onDomainChange,
  onSeverityChange,
  onStatusChange,
  onLimitChange,
  onSearchChange,
  onReset
}) {
  const selects = [
    {
      id: "fi-inc-domain",
      label: "Domain",
      value: domain,
      options: [
        { value: "all", label: "All domains" },
        ...ALL_DOMAINS.map((d) => ({ value: d, label: DOMAIN_META[d].label }))
      ],
      onChange: (v) => onDomainChange(v === "all" ? "all" : v)
    },
    {
      id: "fi-inc-severity",
      label: "Severity",
      value: severity,
      options: [
        { value: "all", label: "All severities" },
        ...ALL_SEVERITIES.map((s) => ({
          value: s,
          label: s.charAt(0).toUpperCase() + s.slice(1)
        }))
      ],
      onChange: (v) => onSeverityChange(v === "all" ? "all" : v)
    }
  ];
  if (mode === "history") {
    selects.push({
      id: "fi-inc-status",
      label: "Lifecycle Status",
      value: status,
      options: [
        { value: "all", label: "All statuses" },
        { value: "active", label: "Active" },
        { value: "acknowledged", label: "Acknowledged" },
        { value: "resolved", label: "Resolved" }
      ],
      onChange: (v) => onStatusChange(v === "all" ? "all" : v)
    });
  }
  selects.push({
    id: "fi-inc-limit",
    label: "Limit",
    value: String(limit),
    options: INCIDENT_LIMITS.map((n) => ({ value: String(n), label: `${n} max` })),
    onChange: (v) => onLimitChange(Number(v) || 50)
  });
  const hasActiveFilters = domain !== "all" || severity !== "all" || mode === "history" && status !== "all" || searchText.trim().length > 0;
  return /* @__PURE__ */ jsxs25("div", { className: "flex flex-col gap-2.5", children: [
    /* @__PURE__ */ jsxs25("div", { role: "tablist", "aria-label": "Incident list scope", className: "fi-tabbar", children: [
      /* @__PURE__ */ jsx27(
        "button",
        {
          type: "button",
          role: "tab",
          "aria-selected": mode === "active",
          onClick: () => onModeChange("active"),
          className: "fi-tab",
          children: "Active Incidents"
        }
      ),
      /* @__PURE__ */ jsx27(
        "button",
        {
          type: "button",
          role: "tab",
          "aria-selected": mode === "history",
          onClick: () => onModeChange("history"),
          className: "fi-tab",
          children: "Incident History"
        }
      )
    ] }),
    /* @__PURE__ */ jsx27(
      FilterBar,
      {
        ariaLabel: "Filter incidents",
        selects,
        searchValue: searchText,
        searchPlaceholder: "Filter title, rule, correlation, provenance...",
        onSearchChange,
        hasActiveFilters,
        onReset
      }
    )
  ] });
}

// src/views/IncidentsView.tsx
import { jsx as jsx28, jsxs as jsxs26 } from "react/jsx-runtime";
function renderIncidentsError(error, onRetry) {
  if (error instanceof ApiClientError && error.kind === "daemon_offline") {
    return /* @__PURE__ */ jsx28(
      StateBanner,
      {
        kind: "daemon_offline",
        title: "Fedora Intelligence daemon is unreachable",
        message: "Unable to load incident records from fi-daemon.service.",
        actionLabel: "Retry",
        onAction: onRetry
      }
    );
  }
  return /* @__PURE__ */ jsx28(
    StateBanner,
    {
      kind: "error",
      title: "Failed loading incident records",
      message: error instanceof Error ? error.message : String(error),
      actionLabel: "Retry",
      onAction: onRetry
    }
  );
}
function filterIncidentsBySearch(items, query) {
  const q = query.trim().toLowerCase();
  if (!q) return [...items];
  return items.filter(
    (inc) => inc.title.toLowerCase().includes(q) || inc.explanation.toLowerCase().includes(q) || inc.rule_id.toLowerCase().includes(q) || inc.incident_id.toLowerCase().includes(q) || inc.provenance.toLowerCase().includes(q) || (inc.correlation_key?.toLowerCase().includes(q) ?? false) || inc.fingerprint.toLowerCase().includes(q)
  );
}
function IncidentsView({
  ctx,
  systemHealth,
  sharedActiveIncidents,
  selectedIncidentId,
  onSelectIncident,
  onOpenDomain,
  onOpenObservation
}) {
  const [mode, setMode] = useState2("active");
  const [domain, setDomain] = useState2("all");
  const [severity, setSeverity] = useState2("all");
  const [status, setStatus] = useState2("all");
  const [limit, setLimit] = useState2(50);
  const [searchText, setSearchText] = useState2("");
  const useSharedActive = mode === "active" && domain === "all" && severity === "all" && limit === 50;
  const activeQuery = useActiveIncidentsQuery(
    ctx,
    {
      domain: domain === "all" ? void 0 : domain,
      severity: severity === "all" ? void 0 : severity,
      limit
    },
    mode === "active" && !useSharedActive
  );
  const historyQuery = useIncidentHistoryQuery(
    ctx,
    {
      domain: domain === "all" ? void 0 : domain,
      status: status === "all" ? void 0 : status,
      severity: severity === "all" ? void 0 : severity,
      limit
    },
    mode === "history"
  );
  const detailQuery = useIncidentDetailQuery(ctx, selectedIncidentId, selectedIncidentId !== null);
  const activeResponse = useSharedActive ? sharedActiveIncidents : activeQuery.data;
  const currentResponse = mode === "active" ? activeResponse : historyQuery.data;
  const rawItems = currentResponse?.items ?? [];
  const filteredItems = useMemo3(
    () => filterIncidentsBySearch(rawItems, searchText),
    [rawItems, searchText]
  );
  const activePool = sharedActiveIncidents?.items ?? activeResponse?.items ?? [];
  const activeCount = sharedActiveIncidents?.count ?? systemHealth?.active_incident_count ?? activePool.length;
  const historyItems = historyQuery.data?.items ?? [];
  const resolvedCount = historyItems.filter((i) => i.status === "resolved").length;
  const latestActivity = useMemo3(() => {
    const all = mode === "history" ? historyItems : activePool;
    if (all.length === 0) return null;
    return all.reduce(
      (latest, item) => Date.parse(item.last_seen_at) > Date.parse(latest.last_seen_at) ? item : latest
    ).last_seen_at;
  }, [mode, historyItems, activePool]);
  const severityCounts = useMemo3(() => {
    const counts = /* @__PURE__ */ new Map();
    for (const item of rawItems) {
      counts.set(item.severity, (counts.get(item.severity) ?? 0) + 1);
    }
    return ALL_SEVERITIES.filter((s) => (counts.get(s) ?? 0) > 0).map((s) => ({
      severity: s,
      count: counts.get(s) ?? 0
    }));
  }, [rawItems]);
  const domainCounts = useMemo3(() => {
    const counts = /* @__PURE__ */ new Map();
    for (const item of rawItems) {
      counts.set(item.domain, (counts.get(item.domain) ?? 0) + 1);
    }
    return ALL_DOMAINS.filter((d) => (counts.get(d) ?? 0) > 0).map((d) => ({
      domain: d,
      count: counts.get(d) ?? 0
    }));
  }, [rawItems]);
  const cachedSelected = useMemo3(
    () => selectedIncidentId ? rawItems.find((i) => i.incident_id === selectedIncidentId) ?? activePool.find((i) => i.incident_id === selectedIncidentId) ?? null : null,
    [selectedIncidentId, rawItems, activePool]
  );
  const resolvedDetailIncident = detailQuery.data?.incident ?? cachedSelected;
  const listError = mode === "active" ? activeQuery.error : historyQuery.error;
  const isListLoading = mode === "active" ? !useSharedActive && activeQuery.isPending && !activeQuery.data : historyQuery.isPending && !historyQuery.data;
  const handleRefresh = () => {
    if (mode === "active" && !useSharedActive) {
      void activeQuery.refetch();
    } else if (mode === "history") {
      void historyQuery.refetch();
    }
    if (selectedIncidentId) {
      void detailQuery.refetch();
    }
  };
  const handleReset = () => {
    setDomain("all");
    setSeverity("all");
    setStatus("all");
    setSearchText("");
  };
  return /* @__PURE__ */ jsxs26("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs26(
      "section",
      {
        "aria-label": "Incident center overview",
        className: "fi-card flex flex-col gap-3.5 p-5",
        children: [
          /* @__PURE__ */ jsxs26("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs26("div", { className: "flex flex-col gap-0.5", children: [
              /* @__PURE__ */ jsx28("h2", { className: "text-sm font-semibold text-(--fi-text-primary)", children: "Incident Center" }),
              /* @__PURE__ */ jsx28("p", { className: "text-xs text-(--fi-text-secondary)", children: "Correlated, deduplicated incidents managed by the deterministic fi-daemon IncidentEngine. Strictly read-only." })
            ] }),
            /* @__PURE__ */ jsx28(ActionButton, { intent: "secondary", size: "sm", onClick: handleRefresh, children: "Refresh Incidents" })
          ] }),
          /* @__PURE__ */ jsxs26("div", { className: "grid grid-cols-2 gap-2.5 sm:grid-cols-4", children: [
            /* @__PURE__ */ jsx28(MetricCard, { label: "Active Incidents", value: String(activeCount) }),
            /* @__PURE__ */ jsx28(
              MetricCard,
              {
                label: mode === "history" ? "History Returned" : "Matching View",
                value: String(filteredItems.length),
                subtext: `of ${rawItems.length} returned`
              }
            ),
            /* @__PURE__ */ jsx28(
              MetricCard,
              {
                label: "Resolved (History)",
                value: mode === "history" ? String(resolvedCount) : "Open History tab"
              }
            ),
            /* @__PURE__ */ jsx28(
              MetricCard,
              {
                label: "Recent Activity",
                value: latestActivity ? formatTimestampShort(latestActivity) : "None",
                mono: true
              }
            )
          ] }),
          severityCounts.length > 0 || domainCounts.length > 0 ? /* @__PURE__ */ jsxs26("div", { className: "flex flex-wrap items-center gap-3 text-xs", children: [
            severityCounts.length > 0 ? /* @__PURE__ */ jsxs26("div", { className: "flex flex-wrap items-center gap-1.5", children: [
              /* @__PURE__ */ jsx28("span", { className: "text-(--ui-text-tertiary)", children: "By severity:" }),
              severityCounts.map(({ severity: sev, count }) => /* @__PURE__ */ jsxs26("span", { className: "inline-flex items-center gap-1", children: [
                /* @__PURE__ */ jsx28(SeverityBadge, { severity: sev }),
                /* @__PURE__ */ jsx28("span", { className: "font-mono tabular-nums text-(--ui-text-secondary)", children: count })
              ] }, sev))
            ] }) : null,
            domainCounts.length > 0 ? /* @__PURE__ */ jsxs26("div", { className: "flex flex-wrap items-center gap-1.5", children: [
              /* @__PURE__ */ jsx28("span", { className: "text-(--ui-text-tertiary)", children: "By domain:" }),
              domainCounts.map(({ domain: dom, count }) => /* @__PURE__ */ jsxs26(Badge11, { variant: "default", children: [
                DOMAIN_META[dom].glyph,
                " ",
                DOMAIN_META[dom].label,
                ": ",
                count
              ] }, dom))
            ] }) : null
          ] }) : null
        ]
      }
    ),
    /* @__PURE__ */ jsx28(
      IncidentFilters,
      {
        mode,
        domain,
        severity,
        status,
        limit,
        searchText,
        onModeChange: (next) => {
          setMode(next);
          if (next === "active") setStatus("all");
        },
        onDomainChange: setDomain,
        onSeverityChange: setSeverity,
        onStatusChange: setStatus,
        onLimitChange: setLimit,
        onSearchChange: setSearchText,
        onReset: handleReset
      }
    ),
    listError ? renderIncidentsError(listError, handleRefresh) : null,
    /* @__PURE__ */ jsxs26("div", { className: "grid grid-cols-1 gap-4 lg:grid-cols-12", children: [
      /* @__PURE__ */ jsx28(
        "section",
        {
          "aria-label": mode === "active" ? "Active incidents list" : "Incident history list",
          className: `flex flex-col gap-2.5 ${selectedIncidentId ? "lg:col-span-7" : "lg:col-span-12"}`,
          children: isListLoading ? /* @__PURE__ */ jsx28(
            StateBanner,
            {
              kind: "loading",
              title: `Loading ${mode === "active" ? "active incidents" : "incident history"}...`,
              message: "Querying bounded read-only incident records from fi-daemon."
            }
          ) : filteredItems.length === 0 ? /* @__PURE__ */ jsx28(
            StateBanner,
            {
              kind: "empty",
              title: mode === "active" ? "No active incidents match current filters" : "No historical incidents match current filters",
              message: rawItems.length === 0 ? "Informational conditions (such as Hermes Webapp TCP 9120 or threshold-controlled battery pause) are not promoted to incidents." : "Clear or relax the active filter criteria to view other incident records."
            }
          ) : filteredItems.map((inc) => /* @__PURE__ */ jsx28(
            IncidentCard,
            {
              incident: inc,
              selected: inc.incident_id === selectedIncidentId,
              onSelect: (id) => onSelectIncident(id === selectedIncidentId ? null : id)
            },
            inc.incident_id
          ))
        }
      ),
      selectedIncidentId ? /* @__PURE__ */ jsx28("div", { className: "lg:col-span-5", children: /* @__PURE__ */ jsx28(
        IncidentDetail,
        {
          incidentId: selectedIncidentId,
          incident: resolvedDetailIncident,
          domainAssessment: resolvedDetailIncident ? systemHealth?.domains[resolvedDetailIncident.domain] ?? null : null,
          isLoading: detailQuery.isPending,
          error: detailQuery.error,
          onClose: () => onSelectIncident(null),
          onOpenDomain,
          onOpenObservation
        }
      ) }) : null
    ] })
  ] });
}

// src/views/ObservationsView.tsx
import { useMemo as useMemo4, useState as useState3 } from "react";

// src/components/ObservationDetail.tsx
import { Badge as Badge12, StatusDot as StatusDot8 } from "@hermes/plugin-sdk";
import { Fragment as Fragment8, jsx as jsx29, jsxs as jsxs27 } from "react/jsx-runtime";
function ObservationDetail({
  observationId,
  observation,
  domainAssessment,
  relatedIncidents = [],
  isLoading,
  error,
  onClose,
  onOpenDomain,
  onOpenIncident
}) {
  if (error instanceof ApiClientError && error.kind === "not_found") {
    return /* @__PURE__ */ jsx29(DetailDrawer, { title: "Observation Not Found", subtitle: observationId, onClose, children: /* @__PURE__ */ jsx29(
      StateBanner,
      {
        kind: "empty",
        title: "Observation record is unavailable",
        message: `Observation '${observationId}' was not found in fi-daemon storage (it may have been superseded or pruned).`
      }
    ) });
  }
  if (error && !observation) {
    const isOffline = error instanceof ApiClientError && error.kind === "daemon_offline";
    return /* @__PURE__ */ jsx29(DetailDrawer, { title: "Observation Unavailable", subtitle: observationId, onClose, children: /* @__PURE__ */ jsx29(
      StateBanner,
      {
        kind: isOffline ? "daemon_offline" : "error",
        title: isOffline ? "Fedora Intelligence daemon is unreachable" : "Failed loading observation detail",
        message: error instanceof Error ? error.message : String(error)
      }
    ) });
  }
  if (isLoading && !observation) {
    return /* @__PURE__ */ jsx29(DetailDrawer, { title: "Loading observation...", subtitle: observationId, onClose, children: /* @__PURE__ */ jsx29(
      StateBanner,
      {
        kind: "loading",
        title: "Loading observation detail...",
        message: "Fetching normalized observation record from fi-daemon."
      }
    ) });
  }
  if (!observation) {
    return /* @__PURE__ */ jsx29(DetailDrawer, { title: "Observation Not Found", subtitle: observationId, onClose, children: /* @__PURE__ */ jsx29(
      StateBanner,
      {
        kind: "empty",
        title: "No observation data available",
        message: `Unable to display observation '${observationId}'.`
      }
    ) });
  }
  const domainMeta = DOMAIN_META[observation.domain];
  const fresh = deriveFreshnessPresentation(observation.freshness);
  const objVal = asObj(observation.value);
  const redactedEntries = objVal ? redactSensitiveEntries(objVal) : [];
  const sanitizedJson = JSON.stringify(sanitizeStructuredValue(observation.value), null, 2);
  return /* @__PURE__ */ jsxs27(
    DetailDrawer,
    {
      title: formatFeatureName(observation.feature),
      subtitle: `ID: ${observation.observation_id} \xB7 Feature: ${observation.feature}`,
      badges: /* @__PURE__ */ jsxs27(Fragment8, { children: [
        /* @__PURE__ */ jsxs27(Badge12, { variant: "default", children: [
          domainMeta.glyph,
          " ",
          domainMeta.label
        ] }),
        /* @__PURE__ */ jsx29(
          AvailabilityBadge,
          {
            availability: observation.availability,
            reason: observation.availability_reason
          }
        ),
        /* @__PURE__ */ jsxs27(
          "span",
          {
            title: fresh.detail,
            className: "inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs text-(--ui-text-secondary)",
            children: [
              /* @__PURE__ */ jsx29(StatusDot8, { tone: fresh.tone }),
              /* @__PURE__ */ jsx29("span", { children: fresh.label })
            ]
          }
        )
      ] }),
      onClose,
      children: [
        /* @__PURE__ */ jsxs27("div", { className: "fi-card-inset flex flex-col gap-1.5 p-3", children: [
          /* @__PURE__ */ jsx29("span", { className: "fi-section-title", children: "Observed Value" }),
          /* @__PURE__ */ jsx29("span", { className: "fi-break text-sm font-medium text-(--fi-text-primary)", children: summarizeObservationValue(observation) }),
          observation.availability_reason ? /* @__PURE__ */ jsxs27("p", { className: "fi-break text-xs text-(--fi-text-secondary)", children: [
            "Availability note: ",
            observation.availability_reason
          ] }) : null,
          observation.availability === "permission_limited" ? /* @__PURE__ */ jsx29("p", { className: "text-xs text-(--fi-text-muted)", children: "Permission-limited telemetry is unavailable under the unprivileged user daemon and is never interpreted as zero or negative." }) : null
        ] }),
        /* @__PURE__ */ jsxs27("div", { className: "grid grid-cols-2 gap-2.5 sm:grid-cols-4", children: [
          /* @__PURE__ */ jsx29(MetricCard, { label: "Type", value: observation.observation_type, mono: true }),
          /* @__PURE__ */ jsx29(MetricCard, { label: "Unit", value: observation.unit ?? "None", mono: true }),
          /* @__PURE__ */ jsx29(MetricCard, { label: "Confidence", value: observation.confidence, mono: true }),
          /* @__PURE__ */ jsx29(MetricCard, { label: "Collector", value: observation.source_collector, mono: true })
        ] }),
        redactedEntries.length > 0 ? /* @__PURE__ */ jsxs27("div", { className: "flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3", children: [
          /* @__PURE__ */ jsx29("span", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: "Structured Attributes (Sensitive Keys Redacted)" }),
          /* @__PURE__ */ jsx29("dl", { className: "grid grid-cols-1 gap-1.5 text-xs sm:grid-cols-2", children: redactedEntries.map(([key, val]) => /* @__PURE__ */ jsxs27("div", { className: "flex flex-col gap-0.5", children: [
            /* @__PURE__ */ jsx29("dt", { className: "font-mono text-(--ui-text-tertiary)", children: key }),
            /* @__PURE__ */ jsx29("dd", { className: "text-(--ui-text-primary)", children: val })
          ] }, key)) })
        ] }) : null,
        /* @__PURE__ */ jsxs27("div", { className: "grid grid-cols-1 gap-2 rounded-lg border border-(--ui-border) p-3 text-xs sm:grid-cols-2", children: [
          /* @__PURE__ */ jsxs27("div", { className: "flex flex-col gap-1", children: [
            /* @__PURE__ */ jsx29("span", { className: "text-(--ui-text-tertiary)", children: "Freshness & Timing" }),
            /* @__PURE__ */ jsxs27("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Collected: ",
              formatTimestampShort(observation.collected_at)
            ] }),
            /* @__PURE__ */ jsxs27("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Source time: ",
              formatTimestampShort(observation.source_timestamp)
            ] }),
            /* @__PURE__ */ jsxs27("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Age: ",
              formatAgeSeconds(observation.freshness.age_seconds),
              " \xB7 Cadence:",
              " ",
              formatIntervalSeconds(observation.freshness.interval_seconds)
            ] }),
            /* @__PURE__ */ jsxs27("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Duration: ",
              formatDurationMs(observation.freshness.last_duration_ms),
              " \xB7 Failures:",
              " ",
              observation.freshness.consecutive_failures
            ] })
          ] }),
          /* @__PURE__ */ jsxs27("div", { className: "flex flex-col gap-1", children: [
            /* @__PURE__ */ jsx29("span", { className: "text-(--ui-text-tertiary)", children: "Provenance & Identity" }),
            /* @__PURE__ */ jsxs27("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Source: ",
              observation.provenance
            ] }),
            /* @__PURE__ */ jsxs27("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Fingerprint: ",
              observation.fingerprint
            ] }),
            /* @__PURE__ */ jsxs27("span", { className: "font-mono text-(--ui-text-secondary)", children: [
              "Correlation: ",
              observation.correlation_key ?? "None"
            ] }),
            /* @__PURE__ */ jsx29("div", { className: "pt-1", children: /* @__PURE__ */ jsxs27(
              ActionButton,
              {
                intent: "secondary",
                size: "sm",
                onClick: () => onOpenDomain(observation.domain),
                children: [
                  "Open ",
                  domainMeta.label,
                  " Domain"
                ]
              }
            ) })
          ] })
        ] }),
        domainAssessment && domainAssessment.data_quality_notes.length > 0 ? /* @__PURE__ */ jsxs27("div", { className: "flex flex-col gap-1 rounded-lg border border-(--ui-border) p-3 text-xs", children: [
          /* @__PURE__ */ jsx29("span", { className: "font-medium text-(--ui-text-primary)", children: "Domain Data-Quality Notes" }),
          /* @__PURE__ */ jsx29("ul", { className: "list-disc pl-4 text-(--ui-text-secondary)", children: domainAssessment.data_quality_notes.map((note) => /* @__PURE__ */ jsx29("li", { children: note }, note)) })
        ] }) : null,
        relatedIncidents.length > 0 ? /* @__PURE__ */ jsxs27("div", { className: "flex flex-col gap-1.5", children: [
          /* @__PURE__ */ jsxs27("span", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: [
            "Related Incidents (",
            relatedIncidents.length,
            ")"
          ] }),
          /* @__PURE__ */ jsx29("div", { className: "flex flex-col gap-1.5", children: relatedIncidents.map((inc) => /* @__PURE__ */ jsxs27(
            "button",
            {
              type: "button",
              onClick: () => onOpenIncident(inc.incident_id),
              className: "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-(--ui-border) p-2.5 text-left text-xs transition-colors hover:border-(--ui-text-primary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)",
              children: [
                /* @__PURE__ */ jsxs27("div", { className: "flex items-center gap-2", children: [
                  /* @__PURE__ */ jsx29(SeverityBadge, { severity: inc.severity }),
                  /* @__PURE__ */ jsx29("span", { className: "font-medium text-(--ui-text-primary)", children: inc.title })
                ] }),
                /* @__PURE__ */ jsx29("span", { className: "font-mono text-(--ui-text-tertiary)", children: inc.incident_id })
              ]
            },
            inc.incident_id
          )) })
        ] }) : null,
        /* @__PURE__ */ jsxs27("details", { className: "rounded-lg border border-(--ui-border) p-3", children: [
          /* @__PURE__ */ jsx29("summary", { className: "cursor-pointer text-xs font-medium text-(--ui-text-secondary) hover:text-(--ui-text-primary)", children: "Sanitized Structured Value (JSON \u2014 Collapsed by Default)" }),
          /* @__PURE__ */ jsx29("pre", { className: "mt-2 overflow-x-auto font-mono text-xs text-(--ui-text-secondary)", children: sanitizedJson })
        ] })
      ]
    }
  );
}

// src/components/ObservationTable.tsx
import { StatusDot as StatusDot9 } from "@hermes/plugin-sdk";
import { jsx as jsx30, jsxs as jsxs28 } from "react/jsx-runtime";
function ObservationTable({
  observations,
  selectedObservationId,
  onSelect
}) {
  return /* @__PURE__ */ jsx30("div", { className: "flex flex-col gap-2", role: "list", "aria-label": "Normalized observations", children: observations.map((obs) => {
    const selected = obs.observation_id === selectedObservationId;
    const domainMeta = DOMAIN_META[obs.domain];
    const fresh = deriveFreshnessPresentation(obs.freshness);
    const ageText = obs.freshness.age_seconds !== null ? formatAgeSeconds(obs.freshness.age_seconds) : null;
    return /* @__PURE__ */ jsxs28(
      "button",
      {
        type: "button",
        role: "listitem",
        "aria-pressed": selected,
        onClick: () => onSelect(obs.observation_id),
        className: "fi-row-item",
        children: [
          /* @__PURE__ */ jsxs28("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs28("div", { className: "flex min-w-0 flex-wrap items-center gap-2", children: [
              /* @__PURE__ */ jsx30("span", { className: "text-xs font-semibold text-(--fi-text-primary)", children: formatFeatureName(obs.feature) }),
              /* @__PURE__ */ jsxs28("span", { className: "fi-pill", children: [
                /* @__PURE__ */ jsx30(DomainIcon, { domain: obs.domain, size: 11 }),
                /* @__PURE__ */ jsx30("span", { children: domainMeta.label })
              ] }),
              /* @__PURE__ */ jsx30("span", { className: "fi-break font-mono text-[11px] text-(--fi-text-muted)", children: obs.feature })
            ] }),
            /* @__PURE__ */ jsxs28("div", { className: "flex flex-wrap items-center gap-2", children: [
              /* @__PURE__ */ jsx30(
                AvailabilityBadge,
                {
                  availability: obs.availability,
                  reason: obs.availability_reason
                }
              ),
              /* @__PURE__ */ jsxs28(
                "span",
                {
                  title: fresh.detail,
                  className: "inline-flex items-center gap-1.5 text-xs tabular-nums text-(--fi-text-secondary)",
                  children: [
                    /* @__PURE__ */ jsx30(StatusDot9, { tone: fresh.tone }),
                    /* @__PURE__ */ jsx30("span", { children: ageText ? `${fresh.label} \xB7 ${ageText}` : fresh.label })
                  ]
                }
              )
            ] })
          ] }),
          /* @__PURE__ */ jsxs28("div", { className: "flex flex-wrap items-center justify-between gap-2 text-xs", children: [
            /* @__PURE__ */ jsxs28("span", { className: "fi-break font-medium text-(--fi-text-primary)", children: [
              summarizeObservationValue(obs),
              obs.unit && typeof obs.value !== "number" ? ` (${obs.unit})` : ""
            ] }),
            /* @__PURE__ */ jsxs28("span", { className: "font-mono text-[11px] text-(--fi-text-muted)", children: [
              "confidence=",
              obs.confidence
            ] })
          ] }),
          /* @__PURE__ */ jsxs28("div", { className: "flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-(--fi-text-muted)", children: [
            /* @__PURE__ */ jsxs28("span", { className: "fi-break", children: [
              "collector=",
              obs.source_collector,
              " \xB7 ",
              obs.provenance
            ] }),
            /* @__PURE__ */ jsx30("span", { children: formatTimestampShort(obs.collected_at) })
          ] })
        ]
      },
      obs.observation_id
    );
  }) });
}

// src/views/ObservationsView.tsx
import { jsx as jsx31, jsxs as jsxs29 } from "react/jsx-runtime";
var OBSERVATION_LIMITS = [50, 100, 200, 500];
function filterObservationsClientSide(items, availability, freshness, searchText) {
  const q = searchText.trim().toLowerCase();
  return items.filter((obs) => {
    if (availability !== "all" && obs.availability !== availability) {
      return false;
    }
    if (freshness !== "all" && deriveFreshnessPresentation(obs.freshness).state !== freshness) {
      return false;
    }
    if (q) {
      const summary = summarizeObservationValue(obs).toLowerCase();
      const label = formatFeatureName(obs.feature).toLowerCase();
      const hit = obs.feature.toLowerCase().includes(q) || label.includes(q) || obs.source_collector.toLowerCase().includes(q) || obs.provenance.toLowerCase().includes(q) || obs.observation_id.toLowerCase().includes(q) || (obs.correlation_key?.toLowerCase().includes(q) ?? false) || summary.includes(q);
      if (!hit) return false;
    }
    return true;
  });
}
function ObservationsView({
  ctx,
  systemHealth,
  activeIncidents,
  domainFilter,
  selectedObservationId,
  onDomainFilterChange,
  onSelectObservation,
  onOpenDomain,
  onOpenIncident
}) {
  const [featureFilter, setFeatureFilter] = useState3("");
  const [availabilityFilter, setAvailabilityFilter] = useState3("all");
  const [freshnessFilter, setFreshnessFilter] = useState3("all");
  const [limit, setLimit] = useState3(100);
  const [searchText, setSearchText] = useState3("");
  const obsQuery = useObservationsQuery(
    ctx,
    {
      domain: domainFilter === "all" ? void 0 : domainFilter,
      feature: featureFilter.trim() || void 0,
      limit
    },
    true
  );
  const detailQuery = useObservationDetailQuery(
    ctx,
    selectedObservationId,
    selectedObservationId !== null
  );
  const rawItems = obsQuery.data?.items ?? [];
  const filteredItems = useMemo4(
    () => filterObservationsClientSide(rawItems, availabilityFilter, freshnessFilter, searchText),
    [rawItems, availabilityFilter, freshnessFilter, searchText]
  );
  const permissionLimitedCount = useMemo4(
    () => rawItems.filter((o) => o.availability === "permission_limited").length,
    [rawItems]
  );
  const staleCount = useMemo4(
    () => rawItems.filter((o) => o.freshness.stale).length,
    [rawItems]
  );
  const cachedSelected = useMemo4(
    () => selectedObservationId ? rawItems.find((o) => o.observation_id === selectedObservationId) ?? null : null,
    [selectedObservationId, rawItems]
  );
  const resolvedObservation = detailQuery.data?.observation ?? cachedSelected;
  const relatedIncidents = useMemo4(() => {
    if (!resolvedObservation) return [];
    return activeIncidents.filter(
      (inc) => inc.observation_ids.includes(resolvedObservation.observation_id) || resolvedObservation.correlation_key !== null && inc.correlation_key === resolvedObservation.correlation_key
    );
  }, [resolvedObservation, activeIncidents]);
  const selects = [
    {
      id: "fi-obs-domain",
      label: "Domain (Server)",
      value: domainFilter,
      options: [
        { value: "all", label: "All domains" },
        ...ALL_DOMAINS.map((d) => ({ value: d, label: DOMAIN_META[d].label }))
      ],
      onChange: (v) => onDomainFilterChange(v === "all" ? "all" : v)
    },
    {
      id: "fi-obs-availability",
      label: "Availability",
      value: availabilityFilter,
      options: [
        { value: "all", label: "All states" },
        ...ALL_FEATURE_AVAILABILITIES.map((a) => ({
          value: a,
          label: a.replaceAll("_", " ")
        }))
      ],
      onChange: (v) => setAvailabilityFilter(v === "all" ? "all" : v)
    },
    {
      id: "fi-obs-freshness",
      label: "Freshness",
      value: freshnessFilter,
      options: [
        { value: "all", label: "All freshness" },
        { value: "fresh", label: "Fresh" },
        { value: "aging", label: "Aging (UI)" },
        { value: "stale", label: "Stale" },
        { value: "unavailable", label: "Unavailable" },
        { value: "unknown", label: "Unknown" }
      ],
      onChange: (v) => setFreshnessFilter(v === "all" ? "all" : v)
    },
    {
      id: "fi-obs-limit",
      label: "Limit",
      value: String(limit),
      options: OBSERVATION_LIMITS.map((n) => ({ value: String(n), label: `${n} max` })),
      onChange: (v) => setLimit(Number(v) || 100)
    }
  ];
  const hasActiveFilters = domainFilter !== "all" || featureFilter.trim().length > 0 || availabilityFilter !== "all" || freshnessFilter !== "all" || searchText.trim().length > 0;
  const handleReset = () => {
    onDomainFilterChange("all");
    setFeatureFilter("");
    setAvailabilityFilter("all");
    setFreshnessFilter("all");
    setSearchText("");
  };
  const handleRefresh = () => {
    void obsQuery.refetch();
    if (selectedObservationId) {
      void detailQuery.refetch();
    }
  };
  return /* @__PURE__ */ jsxs29("div", { className: "flex flex-col gap-4", children: [
    /* @__PURE__ */ jsxs29(
      "section",
      {
        "aria-label": "Observation explorer overview",
        className: "fi-card flex flex-col gap-3.5 p-5",
        children: [
          /* @__PURE__ */ jsxs29("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs29("div", { className: "flex flex-col gap-0.5", children: [
              /* @__PURE__ */ jsx31("h2", { className: "text-sm font-semibold text-(--fi-text-primary)", children: "Observation Explorer" }),
              /* @__PURE__ */ jsx31("p", { className: "text-xs text-(--fi-text-secondary)", children: "Normalized read-only telemetry across all six domains. Missing, null, and permission-limited values are preserved honestly and never coerced to zero." })
            ] }),
            /* @__PURE__ */ jsx31(ActionButton, { intent: "secondary", size: "sm", onClick: handleRefresh, children: "Refresh Observations" })
          ] }),
          /* @__PURE__ */ jsxs29("div", { className: "grid grid-cols-2 gap-2.5 sm:grid-cols-4", children: [
            /* @__PURE__ */ jsx31(
              MetricCard,
              {
                label: "Matching",
                value: String(filteredItems.length),
                subtext: `of ${rawItems.length} returned`
              }
            ),
            /* @__PURE__ */ jsx31(MetricCard, { label: "Permission-Limited", value: String(permissionLimitedCount) }),
            /* @__PURE__ */ jsx31(MetricCard, { label: "Stale", value: String(staleCount) }),
            /* @__PURE__ */ jsx31(MetricCard, { label: "Bounded Limit", value: `${limit} max`, mono: true })
          ] })
        ]
      }
    ),
    /* @__PURE__ */ jsx31(
      FilterBar,
      {
        ariaLabel: "Filter observations",
        selects,
        searchValue: searchText,
        searchPlaceholder: "Search feature, collector, provenance, value...",
        onSearchChange: setSearchText,
        hasActiveFilters,
        onReset: handleReset,
        trailing: /* @__PURE__ */ jsxs29("label", { htmlFor: "fi-obs-feature", className: "flex min-w-[160px] flex-col gap-1 text-xs", children: [
          /* @__PURE__ */ jsx31("span", { className: "text-[11px] font-medium text-(--fi-text-muted)", children: "Exact Feature (Server)" }),
          /* @__PURE__ */ jsx31(
            "input",
            {
              id: "fi-obs-feature",
              type: "text",
              maxLength: 128,
              value: featureFilter,
              placeholder: "e.g. battery_charge",
              onChange: (e) => setFeatureFilter(e.target.value),
              className: "fi-control font-mono"
            }
          )
        ] })
      }
    ),
    obsQuery.error ? /* @__PURE__ */ jsx31(
      StateBanner,
      {
        kind: obsQuery.error instanceof ApiClientError && obsQuery.error.kind === "daemon_offline" ? "daemon_offline" : "error",
        title: obsQuery.error instanceof ApiClientError && obsQuery.error.kind === "daemon_offline" ? "Fedora Intelligence daemon is unreachable" : "Failed loading observations",
        message: obsQuery.error instanceof Error ? obsQuery.error.message : String(obsQuery.error),
        actionLabel: "Retry",
        onAction: handleRefresh
      }
    ) : null,
    /* @__PURE__ */ jsxs29("div", { className: "grid grid-cols-1 gap-4 lg:grid-cols-12", children: [
      /* @__PURE__ */ jsx31(
        "section",
        {
          "aria-label": "Normalized observation results",
          className: `flex flex-col gap-2.5 ${selectedObservationId ? "lg:col-span-7" : "lg:col-span-12"}`,
          children: obsQuery.isPending && !obsQuery.data ? /* @__PURE__ */ jsx31(
            StateBanner,
            {
              kind: "loading",
              title: "Loading normalized observations...",
              message: "Querying bounded read-only observations from fi-daemon."
            }
          ) : filteredItems.length === 0 ? /* @__PURE__ */ jsx31(
            StateBanner,
            {
              kind: "empty",
              title: "No observations match current filters",
              message: rawItems.length === 0 ? "No observations were returned for the selected server domain/feature filter." : "Relax availability, freshness, or text filters to inspect other observations."
            }
          ) : /* @__PURE__ */ jsx31(
            ObservationTable,
            {
              observations: filteredItems,
              selectedObservationId,
              onSelect: (id) => onSelectObservation(id === selectedObservationId ? null : id)
            }
          )
        }
      ),
      selectedObservationId ? /* @__PURE__ */ jsx31("div", { className: "lg:col-span-5", children: /* @__PURE__ */ jsx31(
        ObservationDetail,
        {
          observationId: selectedObservationId,
          observation: resolvedObservation,
          domainAssessment: resolvedObservation ? systemHealth?.domains[resolvedObservation.domain] ?? null : null,
          relatedIncidents,
          isLoading: detailQuery.isPending,
          error: detailQuery.error,
          onClose: () => onSelectObservation(null),
          onOpenDomain,
          onOpenIncident
        }
      ) }) : null
    ] })
  ] });
}

// src/views/OverviewView.tsx
import { Badge as Badge13 } from "@hermes/plugin-sdk";

// src/components/SystemHealthMatrix.tsx
import { jsx as jsx32, jsxs as jsxs30 } from "react/jsx-runtime";
function SystemHealthMatrix({ systemHealth, onSelectDomain }) {
  const counts = ALL_DOMAINS.reduce(
    (acc, d) => {
      const sev = systemHealth.domains[d]?.severity ?? "unknown";
      acc[sev] = (acc[sev] ?? 0) + 1;
      return acc;
    },
    {}
  );
  return /* @__PURE__ */ jsxs30("div", { className: "flex flex-col gap-2.5", "aria-label": "Domain health matrix", children: [
    /* @__PURE__ */ jsx32(
      "div",
      {
        className: "grid grid-cols-6 gap-1.5",
        role: "group",
        "aria-label": "Six domain health segments",
        children: ALL_DOMAINS.map((domain) => {
          const assessment = systemHealth.domains[domain];
          const sev = assessment?.severity ?? "unknown";
          const vars = SEVERITY_CSS_VARS[sev];
          const sevMeta = getSeverityMeta(sev);
          return /* @__PURE__ */ jsxs30(
            "button",
            {
              type: "button",
              onClick: () => onSelectDomain(domain),
              title: `${DOMAIN_META[domain].label}: ${sevMeta.label} \u2014 ${assessment?.summary ?? ""}`,
              "aria-label": `${DOMAIN_META[domain].label} health: ${sevMeta.label}`,
              className: "fi-matrix-seg",
              children: [
                /* @__PURE__ */ jsx32(
                  "div",
                  {
                    "aria-hidden": "true",
                    className: "h-1.5 w-full rounded-full",
                    style: { background: vars.color }
                  }
                ),
                /* @__PURE__ */ jsx32("div", { className: "flex items-center justify-between gap-1", children: /* @__PURE__ */ jsxs30("span", { className: "flex min-w-0 items-center gap-1.5 text-[11px] font-medium text-(--fi-text-primary)", children: [
                  /* @__PURE__ */ jsx32(DomainIcon, { domain, size: 13, className: "text-(--fi-text-muted)" }),
                  /* @__PURE__ */ jsx32("span", { className: "truncate", children: DOMAIN_META[domain].label })
                ] }) }),
                /* @__PURE__ */ jsx32("span", { className: "text-[10px] font-medium", style: { color: vars.text }, children: sevMeta.label })
              ]
            },
            domain
          );
        })
      }
    ),
    /* @__PURE__ */ jsx32("div", { className: "flex flex-wrap items-center gap-3 text-[11px] text-(--fi-text-muted)", children: ["healthy", "attention", "warning", "critical", "info", "unknown"].filter((s) => (counts[s] ?? 0) > 0).map((s) => /* @__PURE__ */ jsxs30("span", { className: "inline-flex items-center gap-1.5 tabular-nums", children: [
      /* @__PURE__ */ jsx32(
        "span",
        {
          "aria-hidden": "true",
          className: "inline-block h-2 w-2 rounded-full",
          style: { background: SEVERITY_CSS_VARS[s].color }
        }
      ),
      /* @__PURE__ */ jsxs30("span", { children: [
        counts[s],
        " ",
        getSeverityMeta(s).label
      ] })
    ] }, s)) })
  ] });
}

// src/views/OverviewView.tsx
import { Fragment as Fragment9, jsx as jsx33, jsxs as jsxs31 } from "react/jsx-runtime";
function renderErrorBanner(error, onRetry) {
  if (error instanceof ApiClientError) {
    if (error.kind === "daemon_offline") {
      return /* @__PURE__ */ jsx33(
        StateBanner,
        {
          kind: "daemon_offline",
          title: "Fedora Intelligence daemon is unreachable",
          message: "fi-daemon.service is not responding over the private user socket. Start or inspect fi-daemon.service and retry.",
          actionLabel: "Retry",
          onAction: onRetry
        }
      );
    }
    if (error.kind === "unauthorized") {
      return /* @__PURE__ */ jsx33(
        StateBanner,
        {
          kind: "error",
          title: "Gateway authentication required",
          message: "Hermes Gateway rejected the request (HTTP 401). Confirm your Hermes Desktop session is connected.",
          actionLabel: "Retry",
          onAction: onRetry
        }
      );
    }
    if (error.kind === "malformed_response") {
      return /* @__PURE__ */ jsx33(
        StateBanner,
        {
          kind: "error",
          title: "Unexpected daemon response",
          message: `Contract validation failed on ${error.endpoint}: ${error.message}`,
          actionLabel: "Retry",
          onAction: onRetry
        }
      );
    }
  }
  return /* @__PURE__ */ jsx33(
    StateBanner,
    {
      kind: "error",
      title: "Failed to load Fedora Intelligence telemetry",
      message: error instanceof Error ? error.message : String(error),
      actionLabel: "Retry",
      onAction: onRetry
    }
  );
}
function OverviewView({
  systemHealth,
  overview,
  capabilitiesFreshness,
  activeIncidents,
  liveEvents,
  gatewayState,
  isLoading,
  error,
  onRetry,
  onSelectDomain,
  onOpenIncidents,
  onOpenCollectors,
  onSelectIncident
}) {
  if (error && !systemHealth && !overview) {
    return /* @__PURE__ */ jsx33("div", { className: "flex flex-col gap-4", children: renderErrorBanner(error, onRetry) });
  }
  if (isLoading && !systemHealth && !overview) {
    return /* @__PURE__ */ jsx33("div", { className: "flex flex-col gap-4", children: /* @__PURE__ */ jsx33(
      StateBanner,
      {
        kind: "loading",
        title: "Loading Fedora Workstation intelligence...",
        message: "Querying cached read-only assessments from fi-daemon via Hermes Gateway."
      }
    ) });
  }
  const collectors = capabilitiesFreshness?.collectors ?? [];
  const collectorByName = /* @__PURE__ */ new Map();
  for (const item of collectors) {
    collectorByName.set(item.collector, item);
  }
  const staleCollectors = collectors.filter((c) => c.freshness?.stale === true);
  const degradedCollectors = collectors.filter((c) => c.capability.status !== "available");
  const availableCollectors = collectors.filter((c) => c.capability.status === "available").length;
  const totalLiveEvents = liveEvents.socketCount + liveEvents.eventBusCount;
  const hostMetrics = overview?.host_metrics ?? null;
  const memUsedBytes = hostMetrics?.mem_total_bytes !== null && hostMetrics?.mem_total_bytes !== void 0 && hostMetrics?.mem_available_bytes !== null && hostMetrics?.mem_available_bytes !== void 0 ? Math.max(0, hostMetrics.mem_total_bytes - hostMetrics.mem_available_bytes) : null;
  const incidentItems = activeIncidents?.items ?? [];
  const incidentsByDomain = /* @__PURE__ */ new Map();
  for (const inc of incidentItems) {
    incidentsByDomain.set(inc.domain, (incidentsByDomain.get(inc.domain) ?? 0) + 1);
  }
  const overallSeverity = systemHealth?.overall_severity ?? "unknown";
  const overallVars = SEVERITY_CSS_VARS[overallSeverity];
  return /* @__PURE__ */ jsxs31("div", { className: "flex flex-col gap-5", children: [
    error ? renderErrorBanner(error, onRetry) : null,
    staleCollectors.length > 0 ? /* @__PURE__ */ jsx33(
      StateBanner,
      {
        kind: "stale",
        title: `${staleCollectors.length} collector(s) reporting stale telemetry`,
        message: `Stale collectors: ${staleCollectors.map((c) => c.collector).join(", ")}.`,
        actionLabel: "Inspect Collectors",
        onAction: onOpenCollectors
      }
    ) : null,
    /* @__PURE__ */ jsxs31("div", { className: "grid grid-cols-1 gap-4 lg:grid-cols-12", children: [
      /* @__PURE__ */ jsxs31(
        "section",
        {
          "aria-label": "Overall system health",
          className: "fi-card flex flex-col justify-between gap-4 p-5 lg:col-span-8",
          style: { borderTop: `2.5px solid ${overallVars.color}` },
          children: [
            /* @__PURE__ */ jsxs31("div", { className: "flex flex-col gap-2.5", children: [
              /* @__PURE__ */ jsxs31("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
                /* @__PURE__ */ jsxs31("div", { className: "flex flex-wrap items-center gap-2", children: [
                  /* @__PURE__ */ jsx33("span", { className: "fi-section-title", children: "System Health" }),
                  /* @__PURE__ */ jsx33(SeverityBadge, { severity: overallSeverity }),
                  /* @__PURE__ */ jsx33(
                    AvailabilityBadge,
                    {
                      availability: degradedCollectors.length > 0 ? "degraded" : systemHealth ? "available" : "unknown"
                    }
                  )
                ] }),
                /* @__PURE__ */ jsx33(
                  FreshnessBadge,
                  {
                    stale: staleCollectors.length > 0 ? true : systemHealth ? false : null,
                    timestamp: systemHealth?.evaluated_at ?? overview?.generated_at
                  }
                )
              ] }),
              /* @__PURE__ */ jsx33("p", { className: "fi-break text-sm font-medium leading-relaxed text-(--fi-text-primary)", children: systemHealth?.summary ?? "Waiting for initial deterministic health assessment." }),
              /* @__PURE__ */ jsxs31("div", { className: "flex flex-wrap items-center gap-3 text-xs text-(--fi-text-muted)", children: [
                /* @__PURE__ */ jsxs31("span", { children: [
                  "Confidence: ",
                  systemHealth?.confidence ?? "unknown"
                ] }),
                /* @__PURE__ */ jsx33("span", { children: "\xB7" }),
                /* @__PURE__ */ jsxs31("span", { className: "tabular-nums", children: [
                  "Active incidents: ",
                  systemHealth?.active_incident_count ?? incidentItems.length
                ] }),
                /* @__PURE__ */ jsx33("span", { children: "\xB7" }),
                /* @__PURE__ */ jsxs31("span", { children: [
                  "PSI thresholds: ",
                  systemHealth?.psi_thresholds_enabled ? "enabled" : "disabled"
                ] })
              ] })
            ] }),
            systemHealth ? /* @__PURE__ */ jsx33(SystemHealthMatrix, { systemHealth, onSelectDomain }) : null
          ]
        }
      ),
      /* @__PURE__ */ jsxs31(
        "section",
        {
          "aria-label": "Daemon and gateway telemetry status",
          className: "fi-card flex flex-col justify-between gap-3.5 p-5 lg:col-span-4",
          children: [
            /* @__PURE__ */ jsxs31("div", { className: "flex flex-col gap-2.5", children: [
              /* @__PURE__ */ jsxs31("div", { className: "flex items-center justify-between gap-2", children: [
                /* @__PURE__ */ jsx33("span", { className: "fi-section-title", children: "Telemetry & Daemon Status" }),
                /* @__PURE__ */ jsx33(
                  AvailabilityBadge,
                  {
                    availability: overview ? "available" : error ? "unavailable" : "unknown"
                  }
                )
              ] }),
              overview ? /* @__PURE__ */ jsxs31("div", { className: "fi-card-inset flex flex-col gap-1 p-3 font-mono text-xs tabular-nums text-(--fi-text-secondary)", children: [
                /* @__PURE__ */ jsxs31("span", { className: "font-semibold text-(--fi-text-primary)", children: [
                  "fi-daemon v",
                  overview.daemon.daemon_version,
                  " \xB7 PID ",
                  overview.daemon.pid
                ] }),
                /* @__PURE__ */ jsxs31("span", { children: [
                  "SQLite v",
                  overview.daemon.db_schema_version,
                  " (",
                  overview.daemon.db_wal_mode ? "WAL" : "std",
                  ") \xB7 D-Bus",
                  " ",
                  overview.daemon.dbus_registered ? "on" : "off"
                ] }),
                collectors.length > 0 ? /* @__PURE__ */ jsxs31("span", { children: [
                  "Collectors: ",
                  availableCollectors,
                  "/",
                  collectors.length,
                  " available"
                ] }) : null
              ] }) : null,
              /* @__PURE__ */ jsxs31("div", { className: "fi-break font-mono text-[11px] tabular-nums text-(--fi-text-muted)", children: [
                "Gateway heartbeats: ",
                totalLiveEvents,
                " (ws=",
                liveEvents.socketCount,
                ", bus=",
                liveEvents.eventBusCount,
                ", seq=",
                liveEvents.lastSeq ?? "-",
                ") \xB7 Gateway:",
                " ",
                String(gatewayState ?? "unknown")
              ] }),
              /* @__PURE__ */ jsx33("p", { className: "text-xs leading-relaxed text-(--fi-text-muted)", children: "Gateway WebSocket ticks confirm plugin liveness only; domain telemetry refreshes on backend-aligned REST polling tiers without triggering collectors." })
            ] }),
            /* @__PURE__ */ jsx33("div", { className: "flex justify-end", children: /* @__PURE__ */ jsx33(ActionButton, { intent: "secondary", size: "sm", onClick: onOpenCollectors, children: "Inspect Collectors" }) })
          ]
        }
      )
    ] }),
    systemHealth ? /* @__PURE__ */ jsxs31("section", { "aria-label": "Domain health summaries", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs31("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
        /* @__PURE__ */ jsx33("h2", { className: "fi-section-title", children: "Intelligence Domains" }),
        /* @__PURE__ */ jsx33("span", { className: "text-xs text-(--fi-text-muted)", children: "Select any domain to open its dedicated view" })
      ] }),
      /* @__PURE__ */ jsx33("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3", children: ALL_DOMAINS.map((domain) => {
        const meta = DOMAIN_META[domain];
        const assessment = systemHealth.domains[domain];
        const sevVars = SEVERITY_CSS_VARS[assessment.severity];
        const colInfo = collectorByName.get(domain);
        const domIncidents = incidentsByDomain.get(domain) ?? 0;
        const unavailCount = colInfo?.capability.unavailable_features.length ?? 0;
        return /* @__PURE__ */ jsxs31(
          "button",
          {
            type: "button",
            onClick: () => onSelectDomain(domain),
            className: "fi-card-interactive flex flex-col gap-2.5 p-4 text-left",
            style: { borderLeft: `3px solid ${sevVars.color}` },
            children: [
              /* @__PURE__ */ jsxs31("div", { className: "flex items-center justify-between gap-2", children: [
                /* @__PURE__ */ jsxs31("span", { className: "flex items-center gap-2.5 text-sm font-semibold text-(--fi-text-primary)", children: [
                  /* @__PURE__ */ jsx33(
                    "span",
                    {
                      className: "fi-icon-badge",
                      style: {
                        background: sevVars.soft,
                        borderColor: sevVars.border,
                        color: sevVars.text
                      },
                      children: /* @__PURE__ */ jsx33(DomainIcon, { domain, size: 15 })
                    }
                  ),
                  /* @__PURE__ */ jsx33("span", { children: meta.label })
                ] }),
                /* @__PURE__ */ jsx33(SeverityBadge, { severity: assessment.severity })
              ] }),
              /* @__PURE__ */ jsx33("p", { className: "fi-break text-xs leading-relaxed text-(--fi-text-secondary)", children: assessment.summary }),
              /* @__PURE__ */ jsxs31("div", { className: "mt-auto flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] text-(--fi-text-muted)", children: [
                /* @__PURE__ */ jsxs31("span", { className: "tabular-nums", children: [
                  assessment.observation_count,
                  " obs",
                  domIncidents > 0 ? ` \xB7 ${domIncidents} inc` : "",
                  unavailCount > 0 ? ` \xB7 ${unavailCount} limited` : ""
                ] }),
                /* @__PURE__ */ jsxs31("div", { className: "flex items-center gap-1.5", children: [
                  /* @__PURE__ */ jsx33(
                    FreshnessBadge,
                    {
                      stale: assessment.stale || colInfo?.freshness?.stale === true,
                      ageSeconds: colInfo?.freshness?.age_seconds ?? null,
                      timestamp: assessment.evaluated_at
                    }
                  ),
                  /* @__PURE__ */ jsx33(UiIcon, { name: "chevron-right", size: 12, className: "text-(--fi-text-subtle)" })
                ] })
              ] })
            ]
          },
          domain
        );
      }) })
    ] }) : null,
    /* @__PURE__ */ jsxs31("div", { className: "grid grid-cols-1 gap-4 lg:grid-cols-12", children: [
      /* @__PURE__ */ jsxs31(
        "section",
        {
          "aria-label": "Host vitals",
          className: "fi-card flex flex-col gap-3 p-4 lg:col-span-6",
          children: [
            /* @__PURE__ */ jsxs31("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
              /* @__PURE__ */ jsx33("span", { className: "fi-section-title", children: "Host & System Vitals" }),
              /* @__PURE__ */ jsxs31("div", { className: "flex items-center gap-2 font-mono text-[11px] text-(--fi-text-muted)", children: [
                /* @__PURE__ */ jsx33("span", { children: hostMetrics?.hostname ?? "Unknown host" }),
                hostMetrics?.uptime_seconds !== null && hostMetrics?.uptime_seconds !== void 0 ? /* @__PURE__ */ jsxs31(Fragment9, { children: [
                  /* @__PURE__ */ jsx33("span", { children: "\xB7" }),
                  /* @__PURE__ */ jsxs31("span", { children: [
                    "Up ",
                    formatUptime(hostMetrics.uptime_seconds)
                  ] })
                ] }) : null
              ] })
            ] }),
            hostMetrics ? /* @__PURE__ */ jsxs31(Fragment9, { children: [
              /* @__PURE__ */ jsxs31("div", { className: "fi-break text-xs text-(--fi-text-secondary)", children: [
                hostMetrics.os_pretty_name ?? "Fedora Linux",
                " \xB7 kernel",
                " ",
                /* @__PURE__ */ jsx33("span", { className: "font-mono", children: hostMetrics.kernel_release ?? "unknown" })
              ] }),
              hostMetrics.cpu_usage_percent !== null ? /* @__PURE__ */ jsx33(ProgressBar, { label: "CPU Utilization", value: hostMetrics.cpu_usage_percent }) : /* @__PURE__ */ jsx33("div", { className: "text-xs text-(--fi-text-muted)", children: "CPU utilization: unavailable" }),
              hostMetrics.mem_used_percent !== null ? /* @__PURE__ */ jsx33(
                ProgressBar,
                {
                  label: "Memory Utilization",
                  value: hostMetrics.mem_used_percent,
                  valueText: `${hostMetrics.mem_used_percent.toFixed(1)}% (${formatBytes(memUsedBytes)} used / ${formatBytes(hostMetrics.mem_available_bytes)} free)`
                }
              ) : /* @__PURE__ */ jsx33("div", { className: "text-xs text-(--fi-text-muted)", children: "Memory utilization: unavailable" }),
              hostMetrics.load_avg_1m !== null ? /* @__PURE__ */ jsxs31("div", { className: "fi-card-inset px-3 py-2 font-mono text-xs tabular-nums text-(--fi-text-muted)", children: [
                "Load average: ",
                hostMetrics.load_avg_1m.toFixed(2),
                " /",
                " ",
                hostMetrics.load_avg_5m?.toFixed(2) ?? "-",
                " /",
                " ",
                hostMetrics.load_avg_15m?.toFixed(2) ?? "-"
              ] }) : null
            ] }) : /* @__PURE__ */ jsx33("span", { className: "text-xs text-(--fi-text-muted)", children: "Host metrics unavailable." })
          ]
        }
      ),
      /* @__PURE__ */ jsxs31(
        "section",
        {
          "aria-label": "Active incidents",
          className: "fi-card flex flex-col gap-3 p-4 lg:col-span-6",
          children: [
            /* @__PURE__ */ jsxs31("div", { className: "flex items-center justify-between gap-2", children: [
              /* @__PURE__ */ jsxs31("h2", { className: "fi-section-title", children: [
                "Active Incidents (",
                incidentItems.length,
                ")"
              ] }),
              /* @__PURE__ */ jsx33(ActionButton, { intent: "secondary", size: "sm", onClick: onOpenIncidents, children: "Open Incident Center" })
            ] }),
            incidentItems.length === 0 ? /* @__PURE__ */ jsx33(
              StateBanner,
              {
                kind: "empty",
                title: "No active incidents",
                message: "Informational observations (such as Hermes Webapp port 9120 or battery threshold-controlled pause) are kept separate from incidents."
              }
            ) : /* @__PURE__ */ jsx33("div", { className: "flex flex-col gap-2", children: incidentItems.slice(0, 3).map((inc) => /* @__PURE__ */ jsxs31(
              "button",
              {
                type: "button",
                onClick: () => onSelectIncident ? onSelectIncident(inc.incident_id) : onOpenIncidents(),
                className: "fi-row-item",
                style: { borderLeftColor: SEVERITY_CSS_VARS[inc.severity].color },
                children: [
                  /* @__PURE__ */ jsxs31("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
                    /* @__PURE__ */ jsxs31("div", { className: "flex min-w-0 flex-wrap items-center gap-2", children: [
                      /* @__PURE__ */ jsx33(SeverityBadge, { severity: inc.severity }),
                      /* @__PURE__ */ jsx33("span", { className: "fi-break text-xs font-semibold text-(--fi-text-primary)", children: inc.title })
                    ] }),
                    /* @__PURE__ */ jsxs31("div", { className: "flex items-center gap-2 text-xs text-(--fi-text-muted)", children: [
                      /* @__PURE__ */ jsx33(Badge13, { variant: "default", children: DOMAIN_META[inc.domain].label }),
                      /* @__PURE__ */ jsxs31("span", { className: "font-mono tabular-nums", children: [
                        inc.occurrence_count,
                        "x"
                      ] })
                    ] })
                  ] }),
                  /* @__PURE__ */ jsx33("span", { className: "fi-break text-xs text-(--fi-text-secondary)", children: inc.explanation })
                ]
              },
              inc.incident_id
            )) })
          ]
        }
      )
    ] })
  ] });
}

// src/views/IntelligenceShell.tsx
import { jsx as jsx34, jsxs as jsxs32 } from "react/jsx-runtime";
function IntelligenceShell({ ctx }) {
  const activeTab = useValue($activeTab);
  const selectedDomain = useValue($selectedDomain);
  const selectedIncidentId = useValue($selectedIncidentId);
  const selectedObservationId = useValue($selectedObservationId);
  const selectedCollector = useValue($selectedCollector);
  const observationDomainFilter = useValue($observationDomainFilter);
  const liveEvents = useValue($liveState);
  const gatewayState = useValue(host.state.gateway);
  const isOverview = activeTab === "overview";
  const isDomains = activeTab === "domains";
  const isIncidents = activeTab === "incidents";
  const isObservations = activeTab === "observations";
  const isCollectors = activeTab === "collectors";
  const systemHealthQuery = useSystemHealthQuery(ctx, true);
  const overviewQuery = useOverviewQuery(ctx, isOverview || isDomains);
  const capFreshQuery = useCapabilitiesFreshnessQuery(ctx, isOverview || isDomains || isCollectors);
  const incidentsQuery = useActiveIncidentsQuery(ctx, 50, isOverview || isIncidents);
  const pingQuery = usePingQuery(ctx, !isOverview && !isDomains);
  const isFetching = systemHealthQuery.isFetching || overviewQuery.isFetching || capFreshQuery.isFetching || incidentsQuery.isFetching || pingQuery.isFetching;
  const primaryError = systemHealthQuery.error ?? overviewQuery.error ?? capFreshQuery.error ?? incidentsQuery.error ?? null;
  const handleRefresh = () => {
    void systemHealthQuery.refetch();
    if (isOverview || isDomains) {
      void overviewQuery.refetch();
    }
    if (isOverview || isDomains || isCollectors) {
      void capFreshQuery.refetch();
    }
    if (isOverview || isIncidents) {
      void incidentsQuery.refetch();
    }
    if (!isOverview && !isDomains) {
      void pingQuery.refetch();
    }
  };
  const activeIncidentCount = systemHealthQuery.data?.active_incident_count ?? incidentsQuery.data?.count ?? 0;
  const currentTabMeta = NAV_TABS.find((t) => t.id === activeTab);
  return /* @__PURE__ */ jsxs32("div", { className: "fi-root", children: [
    /* @__PURE__ */ jsx34(StyleSheet, {}),
    /* @__PURE__ */ jsxs32("div", { className: "fi-shell text-sm", children: [
      /* @__PURE__ */ jsxs32("header", { className: "flex flex-wrap items-center justify-between gap-4", children: [
        /* @__PURE__ */ jsxs32("div", { className: "flex min-w-0 items-center gap-3", children: [
          /* @__PURE__ */ jsx34("span", { className: "fi-emblem", "aria-hidden": "true", children: /* @__PURE__ */ jsx34(FedoraEmblemIcon, { size: 18 }) }),
          /* @__PURE__ */ jsxs32("div", { className: "flex min-w-0 flex-col gap-0.5", children: [
            /* @__PURE__ */ jsxs32("div", { className: "flex flex-wrap items-center gap-2", children: [
              /* @__PURE__ */ jsx34("h1", { className: "text-base font-semibold tracking-tight text-(--fi-text-primary)", children: "Fedora Intelligence" }),
              /* @__PURE__ */ jsxs32("span", { className: "fi-pill fi-pill-accent", children: [
                /* @__PURE__ */ jsx34(UiIcon, { name: "lock", size: 11 }),
                /* @__PURE__ */ jsx34("span", { children: "Read-Only" })
              ] }),
              systemHealthQuery.data ? /* @__PURE__ */ jsx34(SeverityBadge, { severity: systemHealthQuery.data.overall_severity }) : null
            ] }),
            /* @__PURE__ */ jsx34("p", { className: "fi-break text-xs text-(--fi-text-muted)", children: overviewQuery.data?.host_metrics?.os_pretty_name ? `${overviewQuery.data.host_metrics.os_pretty_name} \xB7 Native Hermes Desktop Intelligence` : currentTabMeta?.description ?? "Native Fedora Workstation intelligence layer inside Hermes Desktop" })
          ] })
        ] }),
        /* @__PURE__ */ jsxs32("div", { className: "flex flex-wrap items-center gap-3", children: [
          systemHealthQuery.data ? /* @__PURE__ */ jsx34(FreshnessBadge, { stale: false, timestamp: systemHealthQuery.data.evaluated_at }) : null,
          /* @__PURE__ */ jsxs32(ActionButton, { intent: "primary", disabled: isFetching, onClick: handleRefresh, children: [
            /* @__PURE__ */ jsx34(UiIcon, { name: "refresh", size: 13 }),
            /* @__PURE__ */ jsx34("span", { children: isFetching ? "Refreshing..." : "Refresh" })
          ] })
        ] })
      ] }),
      /* @__PURE__ */ jsx34("nav", { "aria-label": "Fedora Intelligence sections", className: "flex flex-wrap items-center justify-between gap-3", children: /* @__PURE__ */ jsx34("div", { role: "tablist", "aria-label": "Fedora Intelligence views", className: "fi-tabbar", children: NAV_TABS.map((tab) => {
        const selected = activeTab === tab.id;
        return /* @__PURE__ */ jsxs32(
          "button",
          {
            type: "button",
            role: "tab",
            id: `fi-tab-${tab.id}`,
            "aria-selected": selected,
            "aria-controls": `fi-panel-${tab.id}`,
            onClick: () => setActiveTab(tab.id),
            className: "fi-tab",
            children: [
              /* @__PURE__ */ jsx34(TabIcon, { tab: tab.id, size: 14 }),
              /* @__PURE__ */ jsx34("span", { children: tab.label }),
              tab.id === "incidents" && activeIncidentCount > 0 ? /* @__PURE__ */ jsxs32(
                "span",
                {
                  className: "inline-flex h-4 min-w-4 items-center justify-center rounded-full px-1 font-mono text-[10px] font-semibold tabular-nums",
                  style: {
                    background: "var(--fi-attention-soft)",
                    color: "var(--fi-attention-text)"
                  },
                  children: [
                    "(",
                    activeIncidentCount,
                    ")"
                  ]
                }
              ) : null
            ]
          },
          tab.id
        );
      }) }) }),
      /* @__PURE__ */ jsx34(
        "main",
        {
          role: "tabpanel",
          id: `fi-panel-${activeTab}`,
          "aria-labelledby": `fi-tab-${activeTab}`,
          className: "flex min-w-0 flex-1 flex-col gap-4",
          children: isOverview ? /* @__PURE__ */ jsx34(
            OverviewView,
            {
              systemHealth: systemHealthQuery.data,
              overview: overviewQuery.data,
              capabilitiesFreshness: capFreshQuery.data,
              activeIncidents: incidentsQuery.data,
              liveEvents,
              gatewayState,
              isLoading: systemHealthQuery.isPending && overviewQuery.isPending,
              error: primaryError,
              onRetry: handleRefresh,
              onSelectDomain: openDomain,
              onOpenIncidents: () => setActiveTab("incidents"),
              onOpenCollectors: () => setActiveTab("collectors"),
              onSelectIncident: openIncidentDetail
            }
          ) : isDomains ? /* @__PURE__ */ jsx34(
            DomainsView,
            {
              ctx,
              selectedDomain,
              systemHealth: systemHealthQuery.data,
              overview: overviewQuery.data,
              capabilitiesFreshness: capFreshQuery.data,
              onSelectDomain: (dom) => $selectedDomain.set(dom),
              onBackToOverview: () => setActiveTab("overview")
            }
          ) : isIncidents ? /* @__PURE__ */ jsx34(
            IncidentsView,
            {
              ctx,
              systemHealth: systemHealthQuery.data,
              sharedActiveIncidents: incidentsQuery.data,
              selectedIncidentId,
              onSelectIncident: (id) => $selectedIncidentId.set(id),
              onOpenDomain: openDomain,
              onOpenObservation: (obsId, dom) => openObservationDetail(obsId, dom)
            }
          ) : isObservations ? /* @__PURE__ */ jsx34(
            ObservationsView,
            {
              ctx,
              systemHealth: systemHealthQuery.data,
              activeIncidents: incidentsQuery.data?.items ?? [],
              domainFilter: observationDomainFilter,
              selectedObservationId,
              onDomainFilterChange: (dom) => $observationDomainFilter.set(dom),
              onSelectObservation: (id) => $selectedObservationId.set(id),
              onOpenDomain: openDomain,
              onOpenIncident: openIncidentDetail
            }
          ) : isCollectors ? /* @__PURE__ */ jsx34(
            CollectorsView,
            {
              ctx,
              capabilitiesFreshness: capFreshQuery.data,
              isLoading: capFreshQuery.isPending,
              error: capFreshQuery.error,
              selectedCollector,
              onSelectCollector: (name) => $selectedCollector.set(name),
              onRefresh: () => void capFreshQuery.refetch(),
              onOpenDomain: openDomain,
              onOpenObservation: (obsId, dom) => openObservationDetail(obsId, dom)
            }
          ) : null
        }
      )
    ] })
  ] });
}

// src/plugin.tsx
import { jsx as jsx35 } from "react/jsx-runtime";
const PLUGIN_ID = 'fedora-intelligence';
var ROUTE_PATH = "/fedora-intelligence";
var PROBE_EVENT_NAME = `plugin.${PLUGIN_ID}.probe.tick`;
var plugin_default = {
  id: PLUGIN_ID,
  name: "Fedora Intelligence",
  register(ctx) {
    resetPluginState();
    const stopSocket = ctx.socket("/events", (frame) => {
      if (typeof frame === "object" && frame !== null && frame.type === "probe.tick") {
        recordLiveTick("socket", frame);
      }
    });
    const stopEventBus = ctx.onEvent(PROBE_EVENT_NAME, (evt) => {
      const payload = typeof evt === "object" && evt !== null && "payload" in evt ? evt.payload : evt;
      recordLiveTick("event-bus", payload);
    });
    ctx.registerMany([
      {
        id: "nav",
        area: SIDEBAR_NAV_AREA,
        data: {
          path: ROUTE_PATH,
          label: "Fedora Intelligence",
          codicon: "shield"
        }
      },
      {
        id: "page",
        area: ROUTES_AREA,
        data: { path: ROUTE_PATH },
        render: () => /* @__PURE__ */ jsx35(IntelligenceShell, { ctx })
      }
    ]);
    ctx.onDispose(() => {
      stopSocket();
      stopEventBus();
      resetPluginState();
    });
  }
};
export {
  plugin_default as default
};
