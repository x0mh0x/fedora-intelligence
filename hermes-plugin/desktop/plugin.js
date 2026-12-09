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
var $liveState = atom(INITIAL_LIVE_STATE);
function setActiveTab(tab) {
  $activeTab.set(tab);
}
function openDomain(domain) {
  $selectedDomain.set(domain);
  $activeTab.set("domains");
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
  $liveState.set(INITIAL_LIVE_STATE);
}

// src/views/IntelligenceShell.tsx
import { Badge as Badge3, Button as Button4, Separator as Separator2, host, useValue } from "@hermes/plugin-sdk";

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
    return new ApiClientError("plugin_disabled", text, endpoint, 404);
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
  const kindMap = {
    400: "bad_request",
    401: "unauthorized",
    404: "plugin_disabled",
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
    capabilities: capsRaw.map((c) => parseCollectorCapability(c, endpoint))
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

// src/api/client.ts
var ALLOWED_READ_ONLY_ENDPOINTS = [
  "/ping",
  "/daemon/health/system",
  "/daemon/overview",
  "/daemon/capabilities/freshness",
  "/daemon/incidents"
];
function isAllowedReadOnlyPath(path) {
  if (!path.startsWith("/") || path.includes("..") || path.includes("://")) {
    return false;
  }
  const basePath = path.split("?", 1)[0] ?? "";
  return ALLOWED_READ_ONLY_ENDPOINTS.includes(basePath);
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
    getOverview: () => getValidated("/daemon/overview", parseOverviewResponse),
    getCapabilitiesFreshness: () => getValidated("/daemon/capabilities/freshness", parseCapabilitiesFreshnessResponse),
    getActiveIncidents: (limit = 10) => {
      const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
      return getValidated(`/daemon/incidents?limit=${safeLimit}`, parseIncidentsResponse);
    }
  };
}

// src/api/queries.ts
var POLL_INTERVAL_MS = 3e4;
var STALE_TIME_MS = 15e3;
function queryKeys(source) {
  return {
    ping: [source, "fi-ping"],
    systemHealth: [source, "fi-system-health"],
    overview: [source, "fi-overview"],
    capabilitiesFreshness: [source, "fi-capabilities-freshness"],
    activeIncidents: (limit) => [source, "fi-incidents-active", limit]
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
    refetchInterval: POLL_INTERVAL_MS,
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
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useOverviewQuery(ctx, enabled = true) {
  const api = useApiClient(ctx);
  return useQuery({
    queryKey: queryKeys(ctx.source).overview,
    queryFn: () => api.getOverview(),
    refetchInterval: POLL_INTERVAL_MS,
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
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}
function useActiveIncidentsQuery(ctx, limit = 10, enabled = true) {
  const api = useApiClient(ctx);
  return useQuery({
    queryKey: queryKeys(ctx.source).activeIncidents(limit),
    queryFn: () => api.getActiveIncidents(limit),
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled
  });
}

// src/components/FreshnessBadge.tsx
import { StatusDot } from "@hermes/plugin-sdk";
import { jsx, jsxs } from "react/jsx-runtime";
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
  return /* @__PURE__ */ jsxs(
    "span",
    {
      "aria-label": ageText ? `${stateLabel}, updated ${ageText}` : stateLabel,
      className: `inline-flex items-center gap-1.5 text-xs tabular-nums text-(--ui-text-secondary) ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsx(StatusDot, { tone }),
        /* @__PURE__ */ jsx("span", { children: ageText ? `${stateLabel} \xB7 ${ageText}` : stateLabel })
      ]
    }
  );
}

// src/components/SeverityBadge.tsx
import { StatusDot as StatusDot2 } from "@hermes/plugin-sdk";
import { jsx as jsx2, jsxs as jsxs2 } from "react/jsx-runtime";
var SEVERITY_META = {
  healthy: { label: "Healthy", tone: "good", ariaLabel: "Health severity: Healthy" },
  info: { label: "Info", tone: "muted", ariaLabel: "Health severity: Informational" },
  attention: { label: "Attention", tone: "warn", ariaLabel: "Health severity: Attention" },
  warning: { label: "Warning", tone: "warn", ariaLabel: "Health severity: Warning" },
  critical: { label: "Critical", tone: "bad", ariaLabel: "Health severity: Critical" },
  unknown: { label: "Unknown", tone: "muted", ariaLabel: "Health severity: Unknown" }
};
function getSeverityMeta(severity) {
  return SEVERITY_META[severity];
}
function SeverityBadge({ severity, className = "" }) {
  const meta = getSeverityMeta(severity);
  return /* @__PURE__ */ jsxs2(
    "span",
    {
      role: "status",
      "aria-label": meta.ariaLabel,
      className: `inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs font-medium text-(--ui-text-primary) ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsx2(StatusDot2, { tone: meta.tone }),
        /* @__PURE__ */ jsx2("span", { children: meta.label })
      ]
    }
  );
}

// src/views/OverviewView.tsx
import { Badge, Button as Button2, Separator } from "@hermes/plugin-sdk";

// src/components/AvailabilityBadge.tsx
import { StatusDot as StatusDot3 } from "@hermes/plugin-sdk";
import { jsx as jsx3, jsxs as jsxs3 } from "react/jsx-runtime";
var AVAILABILITY_META = {
  available: {
    label: "Available",
    tone: "good",
    description: "Telemetry source is accessible and reporting data."
  },
  degraded: {
    label: "Degraded",
    tone: "warn",
    description: "Partial telemetry available; some optional sources are unavailable."
  },
  unavailable: {
    label: "Unavailable",
    tone: "bad",
    description: "Telemetry source could not be read."
  },
  permission_limited: {
    label: "Permission-Limited",
    tone: "muted",
    description: "Restricted under unprivileged execution; unavailable counts are never zero."
  },
  not_detected: {
    label: "Not Detected",
    tone: "muted",
    description: "Hardware or feature is not present on this machine."
  },
  unsupported: {
    label: "Unsupported",
    tone: "muted",
    description: "Interface is not supported on this platform."
  },
  dependency_missing: {
    label: "Dependency Missing",
    tone: "warn",
    description: "Optional host library or service is not installed."
  },
  temporarily_unavailable: {
    label: "Temporarily Unavailable",
    tone: "warn",
    description: "Host service did not respond in time or is currently offline."
  },
  disabled_by_policy: {
    label: "Disabled by Policy",
    tone: "muted",
    description: "Intentionally disabled by security policy."
  },
  unknown: {
    label: "Unknown",
    tone: "muted",
    description: "Availability has not been determined yet."
  }
};
function getAvailabilityMeta(state) {
  return AVAILABILITY_META[state];
}
function AvailabilityBadge({ availability, reason, className = "" }) {
  const meta = getAvailabilityMeta(availability);
  return /* @__PURE__ */ jsxs3(
    "span",
    {
      title: reason ?? meta.description,
      "aria-label": `Availability: ${meta.label}`,
      className: `inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs text-(--ui-text-secondary) ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsx3(StatusDot3, { tone: meta.tone }),
        /* @__PURE__ */ jsx3("span", { children: meta.label })
      ]
    }
  );
}

// src/components/ProgressBar.tsx
import { jsx as jsx4, jsxs as jsxs4 } from "react/jsx-runtime";
function clampPercent(value) {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, value));
}
function ProgressBar({
  value,
  label,
  valueText,
  thresholdStart,
  thresholdEnd,
  className = ""
}) {
  const pct = clampPercent(value);
  const hasRange = typeof thresholdStart === "number" && typeof thresholdEnd === "number" && thresholdEnd >= thresholdStart;
  const rangeStart = hasRange ? clampPercent(thresholdStart) : 0;
  const rangeWidth = hasRange ? clampPercent(thresholdEnd) - rangeStart : 0;
  return /* @__PURE__ */ jsxs4("div", { className: `flex flex-col gap-1 ${className}`.trim(), children: [
    /* @__PURE__ */ jsxs4("div", { className: "flex items-center justify-between gap-2 text-xs", children: [
      /* @__PURE__ */ jsx4("span", { className: "text-(--ui-text-secondary)", children: label }),
      /* @__PURE__ */ jsx4("span", { className: "font-mono tabular-nums text-(--ui-text-primary)", children: valueText ?? `${pct.toFixed(1)}%` })
    ] }),
    /* @__PURE__ */ jsxs4(
      "div",
      {
        role: "progressbar",
        "aria-label": label,
        "aria-valuemin": 0,
        "aria-valuemax": 100,
        "aria-valuenow": Math.round(pct),
        className: "relative h-2 w-full overflow-hidden rounded-full border border-(--ui-border)",
        children: [
          hasRange ? /* @__PURE__ */ jsx4(
            "div",
            {
              "aria-hidden": "true",
              className: "absolute inset-y-0 opacity-25 bg-(--ui-text-secondary)",
              style: { left: `${rangeStart}%`, width: `${rangeWidth}%` }
            }
          ) : null,
          /* @__PURE__ */ jsx4(
            "div",
            {
              className: "h-full rounded-full bg-(--ui-text-primary) opacity-75",
              style: { width: `${pct}%` }
            }
          )
        ]
      }
    )
  ] });
}

// src/components/StateBanner.tsx
import { Button, StatusDot as StatusDot4 } from "@hermes/plugin-sdk";
import { jsx as jsx5, jsxs as jsxs5 } from "react/jsx-runtime";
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
  return /* @__PURE__ */ jsxs5(
    "div",
    {
      role: meta.role,
      className: `flex items-start justify-between gap-4 rounded-lg border border-(--ui-border) p-4 ${className}`.trim(),
      children: [
        /* @__PURE__ */ jsxs5("div", { className: "flex flex-col gap-1", children: [
          /* @__PURE__ */ jsxs5("div", { className: "flex items-center gap-2 text-xs font-medium text-(--ui-text-primary)", children: [
            /* @__PURE__ */ jsx5(StatusDot4, { tone: meta.tone }),
            /* @__PURE__ */ jsx5("span", { children: heading })
          ] }),
          message ? /* @__PURE__ */ jsx5("p", { className: "text-xs text-(--ui-text-secondary)", children: message }) : null
        ] }),
        actionLabel && onAction ? /* @__PURE__ */ jsx5(Button, { variant: "default", onClick: onAction, children: actionLabel }) : null
      ]
    }
  );
}

// src/views/OverviewView.tsx
import { Fragment, jsx as jsx6, jsxs as jsxs6 } from "react/jsx-runtime";
var DOMAIN_LABELS = {
  hardware: "Hardware",
  power: "Power",
  storage: "Storage",
  network: "Network",
  security: "Security",
  services: "Services"
};
function formatBytesGiB(bytes) {
  if (bytes === null || bytes === void 0 || !Number.isFinite(bytes)) return "Unavailable";
  return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}
function renderErrorBanner(error, onRetry) {
  if (error instanceof ApiClientError) {
    if (error.kind === "daemon_offline") {
      return /* @__PURE__ */ jsx6(
        StateBanner,
        {
          kind: "daemon_offline",
          title: "Fedora Intelligence daemon is unreachable",
          message: "fi-daemon.service is not responding on its private AF_UNIX socket. Check `systemctl --user status fi-daemon.service`.",
          actionLabel: "Retry",
          onAction: onRetry
        }
      );
    }
    if (error.kind === "plugin_disabled") {
      return /* @__PURE__ */ jsx6(
        StateBanner,
        {
          kind: "error",
          title: "Plugin API route unavailable (404)",
          message: "Ensure the plugin is enabled via `hermes plugins enable fedora-intelligence` and `hermes-gateway.service` is running.",
          actionLabel: "Retry",
          onAction: onRetry
        }
      );
    }
    return /* @__PURE__ */ jsx6(
      StateBanner,
      {
        kind: "error",
        title: `API request error (${error.kind})`,
        message: error.message,
        actionLabel: "Retry",
        onAction: onRetry
      }
    );
  }
  return /* @__PURE__ */ jsx6(
    StateBanner,
    {
      kind: "error",
      message: String(error ?? "Unexpected error loading Fedora Intelligence data"),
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
  onOpenCollectors
}) {
  if (isLoading && !systemHealth && !overview) {
    return /* @__PURE__ */ jsx6("div", { className: "flex flex-col gap-4", children: /* @__PURE__ */ jsx6(
      StateBanner,
      {
        kind: "loading",
        title: "Loading Fedora Intelligence overview...",
        message: "Querying cached read-only system health, domain assessments, and collector freshness."
      }
    ) });
  }
  const collectors = capabilitiesFreshness?.collectors ?? [];
  const availableCollectors = collectors.filter((c) => c.capability.status === "available").length;
  const staleCollectors = collectors.filter((c) => c.freshness?.stale === true).length;
  const hostMetrics = overview?.host_metrics ?? null;
  const incidentItems = activeIncidents?.items ?? [];
  const totalLiveEvents = liveEvents.socketCount + liveEvents.eventBusCount;
  return /* @__PURE__ */ jsxs6("div", { className: "flex flex-col gap-5", children: [
    error ? renderErrorBanner(error, onRetry) : null,
    staleCollectors > 0 ? /* @__PURE__ */ jsx6(
      StateBanner,
      {
        kind: "stale",
        title: `${staleCollectors} collector(s) reporting stale telemetry`,
        message: "Cached observations exceeded their freshness window. Availability and freshness are tracked independently.",
        actionLabel: "Inspect Collectors",
        onAction: onOpenCollectors
      }
    ) : null,
    systemHealth ? /* @__PURE__ */ jsxs6(
      "section",
      {
        "aria-label": "Overall system health",
        className: "flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4",
        children: [
          /* @__PURE__ */ jsxs6("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
            /* @__PURE__ */ jsxs6("div", { className: "flex items-center gap-2", children: [
              /* @__PURE__ */ jsx6("span", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: "System Health" }),
              /* @__PURE__ */ jsx6(SeverityBadge, { severity: systemHealth.overall_severity })
            ] }),
            /* @__PURE__ */ jsx6(
              FreshnessBadge,
              {
                stale: staleCollectors > 0,
                timestamp: systemHealth.evaluated_at
              }
            )
          ] }),
          /* @__PURE__ */ jsx6("p", { className: "text-sm text-(--ui-text-primary)", children: systemHealth.summary }),
          /* @__PURE__ */ jsxs6("div", { className: "flex flex-wrap items-center gap-3 text-xs text-(--ui-text-secondary)", children: [
            /* @__PURE__ */ jsxs6("span", { children: [
              "Confidence: ",
              systemHealth.confidence
            ] }),
            /* @__PURE__ */ jsx6("span", { children: "\xB7" }),
            /* @__PURE__ */ jsxs6("span", { className: "tabular-nums", children: [
              "Active incidents: ",
              systemHealth.active_incident_count
            ] }),
            /* @__PURE__ */ jsx6("span", { children: "\xB7" }),
            /* @__PURE__ */ jsxs6("span", { children: [
              "PSI thresholds: ",
              systemHealth.psi_thresholds_enabled ? "enabled" : "disabled"
            ] }),
            collectors.length > 0 ? /* @__PURE__ */ jsxs6(Fragment, { children: [
              /* @__PURE__ */ jsx6("span", { children: "\xB7" }),
              /* @__PURE__ */ jsxs6("span", { className: "tabular-nums", children: [
                "Collectors: ",
                availableCollectors,
                "/",
                collectors.length,
                " available"
              ] })
            ] }) : null
          ] })
        ]
      }
    ) : !error ? /* @__PURE__ */ jsx6(
      StateBanner,
      {
        kind: "empty",
        title: "System health not yet evaluated",
        message: "Waiting for initial domain observations from fi-daemon."
      }
    ) : null,
    systemHealth ? /* @__PURE__ */ jsxs6("section", { "aria-label": "Domain health summaries", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs6("div", { className: "flex items-center justify-between", children: [
        /* @__PURE__ */ jsx6("h2", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: "Intelligence Domains" }),
        /* @__PURE__ */ jsx6("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Select a domain to explore (detailed panels arriving in M1-D2)" })
      ] }),
      /* @__PURE__ */ jsx6("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3", children: ALL_DOMAINS.map((domain) => {
        const assessment = systemHealth.domains[domain];
        const hasQualityNotes = assessment.data_quality_notes.length > 0;
        return /* @__PURE__ */ jsxs6(
          "button",
          {
            type: "button",
            onClick: () => onSelectDomain(domain),
            className: "flex flex-col gap-2 rounded-lg border border-(--ui-border) p-3.5 text-left transition-colors hover:border-(--ui-text-secondary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)",
            children: [
              /* @__PURE__ */ jsxs6("div", { className: "flex items-center justify-between gap-2", children: [
                /* @__PURE__ */ jsx6("span", { className: "text-sm font-medium text-(--ui-text-primary)", children: DOMAIN_LABELS[domain] }),
                /* @__PURE__ */ jsx6(SeverityBadge, { severity: assessment.severity })
              ] }),
              /* @__PURE__ */ jsx6("p", { className: "text-xs text-(--ui-text-secondary)", children: assessment.summary }),
              /* @__PURE__ */ jsxs6("div", { className: "mt-auto flex flex-wrap items-center justify-between gap-2 pt-1 text-xs text-(--ui-text-tertiary)", children: [
                /* @__PURE__ */ jsxs6("span", { className: "tabular-nums", children: [
                  assessment.observation_count,
                  " obs"
                ] }),
                assessment.stale ? /* @__PURE__ */ jsx6(FreshnessBadge, { stale: true, timestamp: assessment.evaluated_at }) : hasQualityNotes ? /* @__PURE__ */ jsxs6("span", { children: [
                  assessment.data_quality_notes.length,
                  " note(s)"
                ] }) : /* @__PURE__ */ jsxs6("span", { children: [
                  "Confidence: ",
                  assessment.confidence
                ] })
              ] })
            ]
          },
          domain
        );
      }) })
    ] }) : null,
    /* @__PURE__ */ jsxs6("section", { "aria-label": "Active incidents", className: "flex flex-col gap-2.5", children: [
      /* @__PURE__ */ jsxs6("div", { className: "flex items-center justify-between", children: [
        /* @__PURE__ */ jsxs6("h2", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: [
          "Active Incidents (",
          incidentItems.length,
          ")"
        ] }),
        /* @__PURE__ */ jsx6(Button2, { variant: "default", onClick: onOpenIncidents, children: "Open Incident Center" })
      ] }),
      incidentItems.length === 0 ? /* @__PURE__ */ jsx6(
        StateBanner,
        {
          kind: "empty",
          title: "No active incidents",
          message: "Informational observations (such as Hermes Webapp port 9120 or battery threshold-controlled pause) are tracked separately."
        }
      ) : /* @__PURE__ */ jsx6("div", { className: "flex flex-col gap-2", children: incidentItems.slice(0, 3).map((inc) => /* @__PURE__ */ jsxs6(
        "div",
        {
          className: "flex flex-wrap items-center justify-between gap-2 rounded-lg border border-(--ui-border) p-3",
          children: [
            /* @__PURE__ */ jsxs6("div", { className: "flex flex-col gap-0.5", children: [
              /* @__PURE__ */ jsxs6("div", { className: "flex items-center gap-2", children: [
                /* @__PURE__ */ jsx6(SeverityBadge, { severity: inc.severity }),
                /* @__PURE__ */ jsx6("span", { className: "text-xs font-medium text-(--ui-text-primary)", children: inc.title })
              ] }),
              /* @__PURE__ */ jsx6("span", { className: "text-xs text-(--ui-text-secondary)", children: inc.explanation })
            ] }),
            /* @__PURE__ */ jsxs6("div", { className: "flex items-center gap-2 text-xs text-(--ui-text-tertiary)", children: [
              /* @__PURE__ */ jsx6(Badge, { variant: "default", children: DOMAIN_LABELS[inc.domain] }),
              /* @__PURE__ */ jsxs6("span", { className: "tabular-nums", children: [
                inc.occurrence_count,
                "x"
              ] })
            ] })
          ]
        },
        inc.incident_id
      )) })
    ] }),
    /* @__PURE__ */ jsx6(Separator, {}),
    /* @__PURE__ */ jsxs6("div", { className: "grid grid-cols-1 gap-3 sm:grid-cols-2", children: [
      /* @__PURE__ */ jsxs6(
        "section",
        {
          "aria-label": "Host vitals",
          className: "flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4",
          children: [
            /* @__PURE__ */ jsx6("span", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: "Host Vitals" }),
            hostMetrics ? /* @__PURE__ */ jsxs6(Fragment, { children: [
              /* @__PURE__ */ jsxs6("div", { className: "text-xs text-(--ui-text-secondary)", children: [
                hostMetrics.os_pretty_name ?? "Fedora Workstation",
                " \xB7 Kernel",
                " ",
                hostMetrics.kernel_release ?? "unknown"
              ] }),
              hostMetrics.cpu_usage_percent !== null ? /* @__PURE__ */ jsx6(ProgressBar, { label: "CPU Usage", value: hostMetrics.cpu_usage_percent }) : null,
              hostMetrics.mem_used_percent !== null ? /* @__PURE__ */ jsx6(
                ProgressBar,
                {
                  label: "Memory Usage",
                  value: hostMetrics.mem_used_percent,
                  valueText: `${hostMetrics.mem_used_percent.toFixed(1)}% (${formatBytesGiB(hostMetrics.mem_available_bytes)} free)`
                }
              ) : null,
              hostMetrics.load_avg_1m !== null ? /* @__PURE__ */ jsxs6("div", { className: "font-mono text-xs tabular-nums text-(--ui-text-tertiary)", children: [
                "Load average: ",
                hostMetrics.load_avg_1m.toFixed(2),
                " /",
                " ",
                hostMetrics.load_avg_5m?.toFixed(2) ?? "-",
                " /",
                " ",
                hostMetrics.load_avg_15m?.toFixed(2) ?? "-"
              ] }) : null
            ] }) : /* @__PURE__ */ jsx6("span", { className: "text-xs text-(--ui-text-tertiary)", children: "Host metrics unavailable." })
          ]
        }
      ),
      /* @__PURE__ */ jsxs6(
        "section",
        {
          "aria-label": "Daemon and gateway telemetry status",
          className: "flex flex-col gap-2.5 rounded-lg border border-(--ui-border) p-4",
          children: [
            /* @__PURE__ */ jsxs6("div", { className: "flex items-center justify-between gap-2", children: [
              /* @__PURE__ */ jsx6("span", { className: "text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)", children: "Daemon & Event Stream" }),
              /* @__PURE__ */ jsx6(
                AvailabilityBadge,
                {
                  availability: overview ? "available" : error ? "unavailable" : "unknown"
                }
              )
            ] }),
            overview ? /* @__PURE__ */ jsxs6("div", { className: "font-mono text-xs tabular-nums text-(--ui-text-secondary)", children: [
              "fi-daemon v",
              overview.daemon.daemon_version,
              " \xB7 PID ",
              overview.daemon.pid,
              " \xB7 SQLite v",
              overview.daemon.db_schema_version,
              " (",
              overview.daemon.db_wal_mode ? "WAL" : "std",
              ") \xB7 D-Bus ",
              overview.daemon.dbus_registered ? "on" : "off"
            ] }) : null,
            /* @__PURE__ */ jsxs6("div", { className: "font-mono text-xs tabular-nums text-(--ui-text-tertiary)", children: [
              "Push ticks: ",
              totalLiveEvents,
              " (ws=",
              liveEvents.socketCount,
              ", bus=",
              liveEvents.eventBusCount,
              ", seq=",
              liveEvents.lastSeq ?? "-",
              ")"
            ] }),
            /* @__PURE__ */ jsxs6("div", { className: "text-xs text-(--ui-text-tertiary)", children: [
              "Gateway state: ",
              String(gatewayState ?? "unknown")
            ] })
          ]
        }
      )
    ] })
  ] });
}

// src/views/PlaceholderView.tsx
import { Badge as Badge2, Button as Button3 } from "@hermes/plugin-sdk";
import { jsx as jsx7, jsxs as jsxs7 } from "react/jsx-runtime";
var PLACEHOLDERS = {
  domains: {
    title: "Domain Explorer",
    milestone: "Scheduled for M1-D2",
    description: "Dedicated read-only panels for Hardware, Power, Storage, Network, Security, and Services will render live observations and domain-specific context here.",
    endpointHint: "GET /daemon/health/domains/{domain} \xB7 GET /daemon/observations?domain={domain}"
  },
  incidents: {
    title: "Incident Center",
    milestone: "Scheduled for M1-D3",
    description: "Active incidents, resolved incident history, correlation keys, and linked observation provenance will be inspected here.",
    endpointHint: "GET /daemon/incidents \xB7 GET /daemon/incidents/history \xB7 GET /daemon/incidents/{id}"
  },
  observations: {
    title: "Observation Explorer",
    milestone: "Scheduled for M1-D3",
    description: "Filterable read-only normalized telemetry explorer across all six domains with explicit availability, confidence, and freshness metadata.",
    endpointHint: "GET /daemon/observations \xB7 GET /daemon/observations/{id}"
  },
  collectors: {
    title: "Collectors & Freshness",
    milestone: "Scheduled for M1-D3",
    description: "Independent availability vs. freshness monitoring across all nine collectors, scheduler cadences, durations, and permission boundaries.",
    endpointHint: "GET /daemon/capabilities/freshness \xB7 GET /daemon/probes/journal"
  }
};
function PlaceholderView({
  tab,
  selectedDomain,
  onBackToOverview
}) {
  const meta = PLACEHOLDERS[tab];
  return /* @__PURE__ */ jsxs7(
    "section",
    {
      "aria-label": meta.title,
      className: "flex flex-col gap-3 rounded-lg border border-(--ui-border) p-5",
      children: [
        /* @__PURE__ */ jsxs7("div", { className: "flex flex-wrap items-center justify-between gap-2", children: [
          /* @__PURE__ */ jsxs7("div", { className: "flex items-center gap-2", children: [
            /* @__PURE__ */ jsx7("h2", { className: "text-sm font-semibold text-(--ui-text-primary)", children: meta.title }),
            /* @__PURE__ */ jsx7(Badge2, { variant: "default", children: meta.milestone }),
            tab === "domains" && selectedDomain ? /* @__PURE__ */ jsxs7(Badge2, { variant: "default", children: [
              "Selected: ",
              selectedDomain
            ] }) : null
          ] }),
          /* @__PURE__ */ jsx7(Button3, { variant: "default", onClick: onBackToOverview, children: "Back to Overview" })
        ] }),
        /* @__PURE__ */ jsx7("p", { className: "text-xs text-(--ui-text-secondary)", children: meta.description }),
        /* @__PURE__ */ jsxs7("p", { className: "font-mono text-xs text-(--ui-text-tertiary)", children: [
          "Backend APIs ready (M1-C4): ",
          meta.endpointHint
        ] })
      ]
    }
  );
}

// src/views/IntelligenceShell.tsx
import { jsx as jsx8, jsxs as jsxs8 } from "react/jsx-runtime";
function IntelligenceShell({ ctx }) {
  const activeTab = useValue($activeTab);
  const selectedDomain = useValue($selectedDomain);
  const liveEvents = useValue($liveState);
  const gatewayState = useValue(host.state.gateway);
  const isOverview = activeTab === "overview";
  const systemHealthQuery = useSystemHealthQuery(ctx, true);
  const overviewQuery = useOverviewQuery(ctx, isOverview);
  const capFreshQuery = useCapabilitiesFreshnessQuery(ctx, isOverview);
  const incidentsQuery = useActiveIncidentsQuery(ctx, 10, isOverview);
  const pingQuery = usePingQuery(ctx, !isOverview);
  const isFetching = systemHealthQuery.isFetching || overviewQuery.isFetching || capFreshQuery.isFetching || incidentsQuery.isFetching || pingQuery.isFetching;
  const primaryError = systemHealthQuery.error ?? overviewQuery.error ?? capFreshQuery.error ?? incidentsQuery.error ?? null;
  const handleRefresh = () => {
    void systemHealthQuery.refetch();
    if (isOverview) {
      void overviewQuery.refetch();
      void capFreshQuery.refetch();
      void incidentsQuery.refetch();
    } else {
      void pingQuery.refetch();
    }
  };
  const activeIncidentCount = systemHealthQuery.data?.active_incident_count ?? incidentsQuery.data?.count ?? 0;
  return /* @__PURE__ */ jsxs8("div", { className: "mx-auto flex h-full w-full max-w-5xl flex-col gap-4 p-6 text-sm", children: [
    /* @__PURE__ */ jsxs8("header", { className: "flex flex-wrap items-start justify-between gap-4", children: [
      /* @__PURE__ */ jsxs8("div", { className: "flex flex-col gap-1", children: [
        /* @__PURE__ */ jsxs8("div", { className: "flex flex-wrap items-center gap-2", children: [
          /* @__PURE__ */ jsx8("h1", { className: "text-base font-semibold text-(--ui-text-primary)", children: "Fedora Intelligence" }),
          /* @__PURE__ */ jsx8(Badge3, { variant: "default", children: "Read-Only" }),
          systemHealthQuery.data ? /* @__PURE__ */ jsx8(SeverityBadge, { severity: systemHealthQuery.data.overall_severity }) : null
        ] }),
        /* @__PURE__ */ jsx8("p", { className: "text-xs text-(--ui-text-tertiary)", children: overviewQuery.data?.host_metrics?.os_pretty_name ? `${overviewQuery.data.host_metrics.os_pretty_name} \xB7 Native Hermes Desktop Intelligence` : "Native Fedora Workstation intelligence layer inside Hermes Desktop" })
      ] }),
      /* @__PURE__ */ jsxs8("div", { className: "flex items-center gap-3", children: [
        systemHealthQuery.data ? /* @__PURE__ */ jsx8(
          FreshnessBadge,
          {
            stale: false,
            timestamp: systemHealthQuery.data.evaluated_at
          }
        ) : null,
        /* @__PURE__ */ jsx8(Button4, { variant: "default", disabled: isFetching, onClick: handleRefresh, children: isFetching ? "Refreshing..." : "Refresh" })
      ] })
    ] }),
    /* @__PURE__ */ jsx8("nav", { "aria-label": "Fedora Intelligence sections", children: /* @__PURE__ */ jsx8(
      "div",
      {
        role: "tablist",
        "aria-label": "Fedora Intelligence views",
        className: "flex flex-wrap items-center gap-1.5",
        children: NAV_TABS.map((tab) => {
          const selected = activeTab === tab.id;
          return /* @__PURE__ */ jsxs8(
            "button",
            {
              type: "button",
              role: "tab",
              id: `fi-tab-${tab.id}`,
              "aria-selected": selected,
              "aria-controls": `fi-panel-${tab.id}`,
              onClick: () => setActiveTab(tab.id),
              className: `inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${selected ? "border-(--ui-text-primary) text-(--ui-text-primary)" : "border-(--ui-border) text-(--ui-text-secondary) hover:text-(--ui-text-primary)"}`,
              children: [
                /* @__PURE__ */ jsx8("span", { children: tab.label }),
                tab.id === "incidents" && activeIncidentCount > 0 ? /* @__PURE__ */ jsxs8("span", { className: "font-mono tabular-nums text-(--ui-text-tertiary)", children: [
                  "(",
                  activeIncidentCount,
                  ")"
                ] }) : null
              ]
            },
            tab.id
          );
        })
      }
    ) }),
    /* @__PURE__ */ jsx8(Separator2, {}),
    /* @__PURE__ */ jsx8(
      "main",
      {
        role: "tabpanel",
        id: `fi-panel-${activeTab}`,
        "aria-labelledby": `fi-tab-${activeTab}`,
        className: "flex flex-1 flex-col gap-4",
        children: activeTab === "overview" ? /* @__PURE__ */ jsx8(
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
            onOpenCollectors: () => setActiveTab("collectors")
          }
        ) : /* @__PURE__ */ jsx8(
          PlaceholderView,
          {
            tab: activeTab,
            selectedDomain,
            onBackToOverview: () => setActiveTab("overview")
          }
        )
      }
    )
  ] });
}

// src/plugin.tsx
import { jsx as jsx9 } from "react/jsx-runtime";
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
        render: () => /* @__PURE__ */ jsx9(IntelligenceShell, { ctx })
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
