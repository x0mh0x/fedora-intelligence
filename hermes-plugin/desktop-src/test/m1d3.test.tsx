/**
 * M1-D3 automated unit & compiled TSX component tests (Node built-in `node:test`).
 * Covers Incident Center, Observation Explorer, Collectors & Freshness Explorer,
 * read-only API/allowlist/error contracts, polling cadences, redaction, and navigation.
 */

import assert from 'node:assert/strict'
import { beforeEach, describe, it } from 'node:test'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  type PluginContext,
  __clearMockQueries,
  __getRecordedQueries,
  __setMockQuery,
} from './sdk-mock'

import { createApiClient, isAllowedReadOnlyPath, isValidResourceId } from '../src/api/client'
import {
  COLLECTORS_POLL_INTERVAL_MS,
  INCIDENTS_POLL_INTERVAL_MS,
  INCIDENT_HISTORY_POLL_INTERVAL_MS,
  OBSERVATIONS_POLL_INTERVAL_MS,
} from '../src/api/queries'
import {
  ApiClientError,
  type CapabilitiesFreshnessResponse,
  type IncidentRecord,
  type IncidentsResponse,
  type NormalizedObservation,
  type ObservationsResponse,
} from '../src/api/types'
import {
  classifyRestError,
  parseIncidentDetailResponse,
  parseObservationDetailResponse,
} from '../src/api/validation'
import { CollectorDetail } from '../src/components/CollectorDetail'
import { IncidentDetail } from '../src/components/IncidentDetail'
import { IncidentFilters } from '../src/components/IncidentFilters'
import { ObservationDetail } from '../src/components/ObservationDetail'
import {
  deriveFreshnessPresentation,
  sanitizeErrorMessage,
  sanitizeStructuredValue,
} from '../src/components/formatters'
import {
  $activeTab,
  $observationDomainFilter,
  $selectedCollector,
  $selectedIncidentId,
  $selectedObservationId,
  openCollectorDetail,
  openIncidentDetail,
  openObservationDetail,
  resetPluginState,
  setActiveTab,
} from '../src/state/navigation'
import { CollectorsView, filterCollectors } from '../src/views/CollectorsView'
import { IncidentsView, filterIncidentsBySearch } from '../src/views/IncidentsView'
import { IntelligenceShell } from '../src/views/IntelligenceShell'
import { ObservationsView, filterObservationsClientSide } from '../src/views/ObservationsView'

const FAKE_CTX: PluginContext = {
  source: 'test-m1d3',
  rest: async () => ({}),
  socket: () => () => {},
  onEvent: () => () => {},
  registerMany: () => {},
  onDispose: () => {},
}

const SAMPLE_ACTIVE_INCIDENT: IncidentRecord = {
  incident_id: 'inc_net_001',
  fingerprint: 'fp_net_wildcard_001',
  rule_id: 'network.listener.unidentified_wildcard',
  domain: 'network',
  severity: 'attention',
  title: 'Unidentified wildcard listener on udp6:42328',
  explanation: 'Local FirewallD permits the port (external reachability not verified).',
  first_seen_at: '2026-12-09T16:08:15.000Z',
  last_seen_at: '2026-12-09T17:08:37.000Z',
  last_evaluated_at: '2026-12-09T17:08:37.000Z',
  occurrence_count: 5,
  status: 'active',
  observation_ids: ['obs_net_listener_42328'],
  provenance: '/proc/net + FirewallD',
  confidence: 'high',
  correlation_key: 'service:gvfs-daemon.service',
  resolved_at: null,
  healthy_streak: 0,
}

const SAMPLE_RESOLVED_INCIDENT: IncidentRecord = {
  incident_id: 'inc_svc_002',
  fingerprint: 'fp_svc_failed_002',
  rule_id: 'services.unit.failed',
  domain: 'services',
  severity: 'warning',
  title: 'Transient user unit failure',
  explanation: 'Recovered after 3 consecutive healthy checks.',
  first_seen_at: '2026-12-09T14:00:00.000Z',
  last_seen_at: '2026-12-09T14:10:00.000Z',
  last_evaluated_at: '2026-12-09T14:15:00.000Z',
  occurrence_count: 2,
  status: 'resolved',
  observation_ids: ['obs_svc_unit_1'],
  provenance: 'systemd --user',
  confidence: 'high',
  correlation_key: 'unit:user:example.service',
  resolved_at: '2026-12-09T14:15:00.000Z',
  healthy_streak: 3,
}

const SAMPLE_OBS_AVAILABLE: NormalizedObservation = {
  observation_id: 'obs_net_listener_42328',
  domain: 'network',
  feature: 'listener:udp6:::42328',
  observation_type: 'state',
  value: {
    protocol: 'udp6',
    port: 42328,
    api_token: 'secret-should-be-redacted',
    nested: { password: 'top-secret-password', safe_label: 'gvfs' },
  },
  unit: null,
  collected_at: '2026-12-09T17:10:00.000Z',
  source_timestamp: null,
  source_collector: 'network',
  availability: 'available',
  availability_reason: null,
  freshness: {
    collected_at: '2026-12-09T17:10:00.000Z',
    last_success_at: '2026-12-09T17:10:00.000Z',
    age_seconds: 20,
    stale: false,
    stale_after_seconds: 180,
    interval_seconds: 60,
    consecutive_failures: 0,
    last_duration_ms: 14.5,
    last_error: null,
  },
  confidence: 'high',
  provenance: '/proc/net/udp6',
  fingerprint: 'fp_obs_42328',
  correlation_key: 'service:gvfs-daemon.service',
}

const SAMPLE_OBS_PERM_LIMITED: NormalizedObservation = {
  observation_id: 'obs_sec_avc',
  domain: 'security',
  feature: 'audit_avc_visibility',
  observation_type: 'state',
  value: null,
  unit: null,
  collected_at: '2026-12-09T17:10:00.000Z',
  source_timestamp: null,
  source_collector: 'security',
  availability: 'permission_limited',
  availability_reason: 'Audit log access requires CAP_AUDIT_READ',
  freshness: {
    collected_at: '2026-12-09T17:05:00.000Z',
    last_success_at: '2026-12-09T17:05:00.000Z',
    age_seconds: 240,
    stale: true,
    stale_after_seconds: 180,
    interval_seconds: 60,
    consecutive_failures: 0,
    last_duration_ms: 9.2,
    last_error: null,
  },
  confidence: 'medium',
  provenance: 'systemd + /var/log/audit',
  fingerprint: 'fp_obs_avc',
  correlation_key: null,
}

const SAMPLE_COLLECTORS_3: CapabilitiesFreshnessResponse = {
  api_version: 'v1',
  mode: 'read_only',
  generated_at: '2026-12-09T17:10:00.000Z',
  collectors: [
    {
      collector: 'hardware',
      capability: {
        collector: 'hardware',
        status: 'available',
        reason: null,
        missing_permissions: [],
        available_features: ['cpu_scaling', 'cpu_package_temp'],
        unavailable_features: ['discrete_gpu:not_detected'],
        last_checked_at: '2026-12-09T17:10:00.000Z',
      },
      freshness: {
        collected_at: '2026-12-09T17:08:00.000Z',
        last_success_at: '2026-12-09T17:08:00.000Z',
        age_seconds: 120,
        stale: true,
        stale_after_seconds: 45,
        interval_seconds: 15,
        consecutive_failures: 2,
        last_duration_ms: 18.4,
        last_error: 'Traceback (most recent call last):\n  File "hw.py", line 12\nOSError: hwmon read timeout token=leak123',
      },
    },
    {
      collector: 'security',
      capability: {
        collector: 'security',
        status: 'degraded',
        reason: 'AVC visibility is permission-limited under unprivileged user daemon',
        missing_permissions: ['CAP_AUDIT_READ'],
        available_features: ['selinux_status', 'kernel_security_posture'],
        unavailable_features: ['audit_avc_visibility:permission_limited'],
        last_checked_at: '2026-12-09T17:10:00.000Z',
      },
      freshness: {
        collected_at: '2026-12-09T17:09:00.000Z',
        last_success_at: '2026-12-09T17:09:00.000Z',
        age_seconds: 75,
        stale: false,
        stale_after_seconds: 180,
        interval_seconds: 60,
        consecutive_failures: 0,
        last_duration_ms: null,
        last_error: null,
      },
    },
    {
      collector: 'journal_probe',
      capability: {
        collector: 'journal_probe',
        status: 'unavailable',
        reason: 'Probe metadata pending',
        missing_permissions: [],
        available_features: ['user_journal_read'],
        unavailable_features: ['system_journal_read:disabled_by_policy'],
        last_checked_at: '2026-12-09T17:10:00.000Z',
      },
      freshness: null,
    },
  ],
}

describe('M1-D3 API allowlist, detail parsers, 404 classification, and polling cadences', () => {
  it('enforces strict GET-only allowlist for incident, observation, and capability routes', () => {
    assert.equal(isAllowedReadOnlyPath('/daemon/incidents?domain=network&severity=attention&limit=50'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/incidents/history?status=resolved&limit=100'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/incidents/inc_net_001'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/observations?domain=power&feature=battery_charge&limit=100'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/observations/obs_net_listener_42328'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/capabilities'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/capabilities/freshness'), true)

    assert.equal(isAllowedReadOnlyPath('/daemon/incidents?status=resolved'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/incidents/history?status=dismissed'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/incidents/inc_1/acknowledge'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/incidents/..%2Fsecret'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/observations/obs_1?extra=1'), false)
    assert.equal(isValidResourceId('../etc'), false)
  })

  it('validates IncidentDetailResponse & ObservationDetailResponse and rejects malformed shapes', () => {
    const incDetail = parseIncidentDetailResponse({
      api_version: 'v1',
      mode: 'read_only',
      generated_at: '2026-12-09T17:10:00.000Z',
      incident: SAMPLE_ACTIVE_INCIDENT,
    })
    assert.equal(incDetail.incident.incident_id, 'inc_net_001')

    const obsDetail = parseObservationDetailResponse({
      api_version: 'v1',
      mode: 'read_only',
      generated_at: '2026-12-09T17:10:00.000Z',
      observation: SAMPLE_OBS_PERM_LIMITED,
    })
    assert.equal(obsDetail.observation.value, null)
    assert.equal(obsDetail.observation.availability, 'permission_limited')

    assert.throws(
      () => parseIncidentDetailResponse({ api_version: 'v1', mode: 'read_only', generated_at: 'now', incident: {} }),
      (e: unknown) => e instanceof ApiClientError && e.kind === 'malformed_response'
    )
    assert.throws(
      () => parseObservationDetailResponse({ api_version: 'v1', mode: 'read_only', generated_at: 'now', observation: null }),
      (e: unknown) => e instanceof ApiClientError && e.kind === 'malformed_response'
    )
  })

  it('classifies 404 on detail endpoints as not_found while keeping /ping 404 as plugin_disabled', () => {
    assert.equal(classifyRestError(new Error('HTTP 404 Not Found'), '/daemon/incidents/inc_missing').kind, 'not_found')
    assert.equal(classifyRestError(new Error('HTTP 404 Not Found'), '/daemon/observations/obs_missing').kind, 'not_found')
    assert.equal(classifyRestError({ error_code: 'not_found', message: 'gone' }, '/daemon/incidents/inc_1').kind, 'not_found')
    assert.equal(classifyRestError(new Error('HTTP 404 Not Found'), '/ping').kind, 'plugin_disabled')
  })

  it('clamps bounded limits and matches Section 9 conservative polling constants', async () => {
    const paths: string[] = []
    const api = createApiClient(async (p) => {
      paths.push(p)
      return { api_version: 'v1', mode: 'read_only', generated_at: '2026-12-09T17:10:00Z', count: 0, items: [] }
    })

    await api.getIncidentHistory({ domain: 'network', status: 'resolved', severity: 'warning', limit: 999 })
    await api.getObservations({ domain: 'security', feature: 'selinux_status', limit: 9999 })

    assert.equal(paths[0], '/daemon/incidents/history?domain=network&status=resolved&severity=warning&limit=200')
    assert.equal(paths[1], '/daemon/observations?domain=security&feature=selinux_status&limit=500')

    assert.equal(INCIDENTS_POLL_INTERVAL_MS, 30_000)
    assert.equal(INCIDENT_HISTORY_POLL_INTERVAL_MS, 120_000)
    assert.equal(OBSERVATIONS_POLL_INTERVAL_MS, 60_000)
    assert.equal(COLLECTORS_POLL_INTERVAL_MS, 30_000)
  })
})

describe('M1-D3 freshness derivation, redaction, error sanitization, and filter logic', () => {
  it('derives all five freshness states cleanly without mutating backend severity', () => {
    assert.equal(deriveFreshnessPresentation(null).state, 'unknown')
    assert.equal(
      deriveFreshnessPresentation({
        collected_at: null,
        last_success_at: null,
        age_seconds: null,
        stale: false,
        stale_after_seconds: 90,
        interval_seconds: 30,
        consecutive_failures: 0,
        last_duration_ms: null,
        last_error: null,
      }).state,
      'unavailable'
    )
    assert.equal(deriveFreshnessPresentation(SAMPLE_OBS_AVAILABLE.freshness).state, 'fresh')
    const aging = deriveFreshnessPresentation(SAMPLE_COLLECTORS_3.collectors[1]!.freshness)
    assert.equal(aging.state, 'aging')
    assert.equal(aging.uiDerived, true)
    assert.equal(deriveFreshnessPresentation(SAMPLE_OBS_PERM_LIMITED.freshness).state, 'stale')
  })

  it('recursively redacts sensitive keys and strips multi-line tracebacks from collector errors', () => {
    const sanitized = sanitizeStructuredValue(SAMPLE_OBS_AVAILABLE.value) as Record<string, unknown>
    assert.equal(sanitized.api_token, '[redacted]')
    assert.equal((sanitized.nested as Record<string, unknown>).password, '[redacted]')
    assert.equal((sanitized.nested as Record<string, unknown>).safe_label, 'gvfs')

    const cleanErr = sanitizeErrorMessage(SAMPLE_COLLECTORS_3.collectors[0]!.freshness?.last_error)
    assert.ok(cleanErr !== null)
    assert.doesNotMatch(cleanErr!, /Traceback|File "hw\.py"|leak123/)
    assert.match(cleanErr!, /\[redacted\]/)
  })

  it('filters incidents, observations, and collectors accurately', () => {
    assert.equal(filterIncidentsBySearch([SAMPLE_ACTIVE_INCIDENT, SAMPLE_RESOLVED_INCIDENT], 'gvfs').length, 1)
    assert.equal(
      filterObservationsClientSide([SAMPLE_OBS_AVAILABLE, SAMPLE_OBS_PERM_LIMITED], 'permission_limited', 'stale', 'avc')
        .length,
      1
    )
    assert.equal(filterCollectors(SAMPLE_COLLECTORS_3.collectors, 'degraded', 'aging', 'selinux').length, 1)
  })
})

describe('M1-D3 Incident Center rendering and strict read-only lifecycle guarantees', () => {
  beforeEach(() => {
    resetPluginState()
    __clearMockQueries()
  })

  it('renders IncidentsView with severity/domain breakdowns, active list, detail panel, and ZERO mutation controls', () => {
    const sharedActive: IncidentsResponse = {
      api_version: 'v1',
      mode: 'read_only',
      generated_at: '2026-12-09T17:10:00.000Z',
      count: 1,
      items: [SAMPLE_ACTIVE_INCIDENT],
    }

    __setMockQuery('fi-incident-detail:inc_net_001', {
      data: {
        api_version: 'v1',
        mode: 'read_only',
        generated_at: '2026-12-09T17:10:00.000Z',
        incident: SAMPLE_ACTIVE_INCIDENT,
      },
    })

    const html = renderToStaticMarkup(
      <IncidentsView
        ctx={FAKE_CTX}
        systemHealth={undefined}
        sharedActiveIncidents={sharedActive}
        selectedIncidentId="inc_net_001"
        onSelectIncident={() => {}}
        onOpenDomain={() => {}}
        onOpenObservation={() => {}}
      />
    )
    assert.match(html, /Incident Center/)
    assert.match(html, /Unidentified wildcard listener on udp6:42328/)
    assert.match(html, /By severity:/)
    assert.match(html, /By domain:/)
    assert.match(html, /service:gvfs-daemon\.service/)
    assert.match(html, /obs_net_listener_42328/)
    assert.match(html, /5x/)
    assert.doesNotMatch(html, /Acknowledge Incident|Resolve Incident|Dismiss|Delete Incident|Remediate/i)

    // Verify detail query uses on-demand refetchInterval: false
    const detailCall = __getRecordedQueries().find((q) => q.queryKey[1] === 'fi-incident-detail')
    assert.equal(detailCall?.refetchInterval, false)
  })

  it('renders IncidentFilters history status options and IncidentDetail missing/resolved/offline states', () => {
    const histFilterHtml = renderToStaticMarkup(
      <IncidentFilters
        mode="history"
        domain="all"
        severity="all"
        status="resolved"
        limit={50}
        searchText=""
        onModeChange={() => {}}
        onDomainChange={() => {}}
        onSeverityChange={() => {}}
        onStatusChange={() => {}}
        onLimitChange={() => {}}
        onSearchChange={() => {}}
        onReset={() => {}}
      />
    )
    assert.match(histFilterHtml, /Lifecycle Status/)
    assert.match(histFilterHtml, /Resolved/)

    const resolvedHtml = renderToStaticMarkup(
      <IncidentDetail
        incidentId="inc_svc_002"
        incident={SAMPLE_RESOLVED_INCIDENT}
        isLoading={false}
        error={null}
        onClose={() => {}}
        onOpenDomain={() => {}}
        onOpenObservation={() => {}}
      />
    )
    assert.match(resolvedHtml, /Resolved/)
    assert.match(resolvedHtml, /Healthy Streak/)

    const missingHtml = renderToStaticMarkup(
      <IncidentDetail
        incidentId="inc_gone"
        incident={null}
        isLoading={false}
        error={new ApiClientError('not_found', 'Not found', '/daemon/incidents/inc_gone', 404)}
        onClose={() => {}}
        onOpenDomain={() => {}}
        onOpenObservation={() => {}}
      />
    )
    assert.match(missingHtml, /Incident record is unavailable/)

    const offlineHtml = renderToStaticMarkup(
      <IncidentDetail
        incidentId="inc_off"
        incident={null}
        isLoading={false}
        error={new ApiClientError('daemon_offline', 'offline', '/daemon/incidents/inc_off', 503)}
        onClose={() => {}}
        onOpenDomain={() => {}}
        onOpenObservation={() => {}}
      />
    )
    assert.match(offlineHtml, /Fedora Intelligence daemon is unreachable/)
  })
})

describe('M1-D3 Observation Explorer rendering, redaction, and non-zero integrity', () => {
  beforeEach(() => {
    resetPluginState()
    __clearMockQueries()
  })

  it('renders ObservationsView with available + permission-limited/stale rows and redacted collapsed JSON detail', () => {
    const obsResp: ObservationsResponse = {
      api_version: 'v1',
      mode: 'read_only',
      generated_at: '2026-12-09T17:10:00.000Z',
      count: 2,
      items: [SAMPLE_OBS_AVAILABLE, SAMPLE_OBS_PERM_LIMITED],
    }

    __setMockQuery('fi-observations:all::100', { data: obsResp })
    __setMockQuery('fi-observation-detail:obs_net_listener_42328', {
      data: {
        api_version: 'v1',
        mode: 'read_only',
        generated_at: '2026-12-09T17:10:00.000Z',
        observation: SAMPLE_OBS_AVAILABLE,
      },
    })

    const html = renderToStaticMarkup(
      <ObservationsView
        ctx={FAKE_CTX}
        systemHealth={undefined}
        activeIncidents={[SAMPLE_ACTIVE_INCIDENT]}
        domainFilter="all"
        selectedObservationId="obs_net_listener_42328"
        onDomainFilterChange={() => {}}
        onSelectObservation={() => {}}
        onOpenDomain={() => {}}
        onOpenIncident={() => {}}
      />
    )
    assert.match(html, /Observation Explorer/)
    assert.match(html, /Permission-limited \(unavailable\)/)
    assert.match(html, /Stale · 4m ago/)
    assert.match(html, /Related Incidents \(1\)/)
    assert.match(html, /\[redacted\]/)
    assert.doesNotMatch(html, /secret-should-be-redacted|top-secret-password/)
    // Collapsed by default: `<details` without `open`
    assert.match(html, /<details class="rounded-lg border/)
    assert.doesNotMatch(html, /<details[^>]*\bopen\b/)

    const detailCall = __getRecordedQueries().find((q) => q.queryKey[1] === 'fi-observation-detail')
    assert.equal(detailCall?.refetchInterval, false)
  })

  it('renders ObservationDetail permission_limited non-zero explanation and missing 404 state', () => {
    const permHtml = renderToStaticMarkup(
      <ObservationDetail
        observationId="obs_sec_avc"
        observation={SAMPLE_OBS_PERM_LIMITED}
        isLoading={false}
        error={null}
        onClose={() => {}}
        onOpenDomain={() => {}}
        onOpenIncident={() => {}}
      />
    )
    assert.match(permHtml, /never interpreted as zero or negative/i)
    assert.match(permHtml, /CAP_AUDIT_READ/)

    const missingHtml = renderToStaticMarkup(
      <ObservationDetail
        observationId="obs_missing"
        observation={null}
        isLoading={false}
        error={new ApiClientError('not_found', 'not found', '/daemon/observations/obs_missing', 404)}
        onClose={() => {}}
        onOpenDomain={() => {}}
        onOpenIncident={() => {}}
      />
    )
    assert.match(missingHtml, /Observation record is unavailable/)
  })
})

describe('M1-D3 Collectors & Freshness Explorer and 5-tab shell navigation', () => {
  beforeEach(() => {
    resetPluginState()
    __clearMockQueries()
  })

  it('renders dynamic collector count (3, not hardcoded 9), separate availability vs freshness, sanitized errors, and ZERO trigger controls', () => {
    __setMockQuery('fi-journal-probe', {
      data: {
        api_version: 'v1',
        mode: 'read_only',
        generated_at: '2026-12-09T17:10:00.000Z',
        probe: {
          collected_at: '2026-12-09T17:10:00.000Z',
          journal_scope: 'user_only',
          system_journal_policy_disabled: true,
          data_threshold_bytes: 256,
          cached: true,
          sd_journal_available: true,
          system_journal_readable: false,
          user_journal_readable: true,
          system_entries_sampled: 0,
          user_entries_sampled: 1,
          effective_uid: 1000,
          effective_groups: ['husain'],
          boot_id: 'boot-1',
        },
        capability: SAMPLE_COLLECTORS_3.collectors[2]!.capability,
      },
    })

    const html = renderToStaticMarkup(
      <CollectorsView
        ctx={FAKE_CTX}
        capabilitiesFreshness={SAMPLE_COLLECTORS_3}
        isLoading={false}
        error={null}
        selectedCollector="hardware"
        onSelectCollector={() => {}}
        onRefresh={() => {}}
        onOpenDomain={() => {}}
        onOpenObservation={() => {}}
      />
    )
    assert.match(html, /Collectors &amp; Freshness/)
    assert.match(html, /1 available collector\(s\) have stale data/)
    assert.match(html, /Aging \(UI\)/)
    assert.match(html, /FI_JOURNAL_SCOPE=user_only/)
    assert.match(html, /256 bytes/)
    assert.match(html, /Failures: 2/)
    assert.match(html, /Duration: Unavailable/)
    assert.doesNotMatch(html, /Traceback|leak123/)
    assert.doesNotMatch(html, /Run Collector|Trigger Collector|Restart Collector|Reconfigure/i)

    const detailHtml = renderToStaticMarkup(
      <CollectorDetail
        item={SAMPLE_COLLECTORS_3.collectors[1]!}
        associatedObservations={[SAMPLE_OBS_PERM_LIMITED]}
        onClose={() => {}}
        onOpenDomain={() => {}}
        onOpenObservation={() => {}}
      />
    )
    assert.match(detailHtml, /CAP_AUDIT_READ/)
    assert.match(detailHtml, /Associated Observations \(1\)/)
    assert.match(detailHtml, /Direct collector execution, restarts, and reconfiguration are disabled/)
  })

  it('wires all 5 IntelligenceShell tabs to live views and resets cross-view navigation atoms cleanly', () => {
    openIncidentDetail('inc_net_001')
    assert.equal($activeTab.get(), 'incidents')
    assert.equal($selectedIncidentId.get(), 'inc_net_001')

    openObservationDetail('obs_sec_avc', 'security')
    assert.equal($activeTab.get(), 'observations')
    assert.equal($selectedObservationId.get(), 'obs_sec_avc')
    assert.equal($observationDomainFilter.get(), 'security')

    openCollectorDetail('hardware')
    assert.equal($activeTab.get(), 'collectors')
    assert.equal($selectedCollector.get(), 'hardware')

    const shellCollectors = renderToStaticMarkup(<IntelligenceShell ctx={FAKE_CTX} />)
    assert.match(shellCollectors, /Collectors &amp; Freshness/)
    assert.doesNotMatch(shellCollectors, /Scheduled for M1-D3/)

    setActiveTab('observations')
    const shellObs = renderToStaticMarkup(<IntelligenceShell ctx={FAKE_CTX} />)
    assert.match(shellObs, /Observation Explorer/)

    resetPluginState()
    assert.equal($activeTab.get(), 'overview')
    assert.equal($selectedIncidentId.get(), null)
    assert.equal($selectedObservationId.get(), null)
    assert.equal($selectedCollector.get(), null)
    assert.equal($observationDomainFilter.get(), 'all')
  })
})
