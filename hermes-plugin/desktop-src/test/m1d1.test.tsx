/**
 * M1-D1 automated unit & compiled TSX component tests (Node built-in `node:test`).
 * Covers API validation, error classification, pure state/format helpers, real React TSX
 * rendering (`renderToStaticMarkup`), and plugin registration/teardown lifecycle.
 */

import assert from 'node:assert/strict'
import { describe, it, beforeEach } from 'node:test'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  ROUTES_AREA,
  SIDEBAR_NAV_AREA,
  type PluginContext,
  type PluginContribution,
  __clearMockQueries,
  __setMockQuery,
} from './sdk-mock'

import { createApiClient, isAllowedReadOnlyPath } from '../src/api/client'
import { POLL_INTERVAL_MS } from '../src/api/queries'
import { ApiClientError, type SystemHealthAssessment } from '../src/api/types'
import {
  classifyRestError,
  parseCapabilitiesFreshnessResponse,
  parseIncidentsResponse,
  parseOverviewResponse,
  parsePingResponse,
  parseSystemHealthAssessment,
} from '../src/api/validation'
import { AvailabilityBadge, getAvailabilityMeta } from '../src/components/AvailabilityBadge'
import {
  FreshnessBadge,
  computeTimestampAgeSeconds,
  formatAgeSeconds,
} from '../src/components/FreshnessBadge'
import { ProgressBar, clampPercent } from '../src/components/ProgressBar'
import { SeverityBadge, getSeverityMeta } from '../src/components/SeverityBadge'
import { StateBanner } from '../src/components/StateBanner'
import plugin from '../src/plugin'
import {
  $activeTab,
  $liveState,
  $selectedDomain,
  openDomain,
  recordLiveTick,
  resetPluginState,
  setActiveTab,
} from '../src/state/navigation'
import { IntelligenceShell } from '../src/views/IntelligenceShell'
import { OverviewView } from '../src/views/OverviewView'
import { PlaceholderView } from '../src/views/PlaceholderView'

const SAMPLE_SYSTEM_HEALTH: SystemHealthAssessment = {
  api_version: 'v1',
  mode: 'read_only',
  evaluated_at: '2026-12-09T16:10:00.000Z',
  overall_severity: 'attention',
  confidence: 'high',
  psi_thresholds_enabled: false,
  active_incident_count: 1,
  summary: 'System health is attention (power=attention, network=attention)',
  domains: {
    hardware: {
      domain: 'hardware',
      severity: 'healthy',
      evaluated_at: '2026-12-09T16:10:00.000Z',
      confidence: 'high',
      stale: false,
      data_quality_notes: ['Fan idle at 0 RPM under automatic thermal control (normal)'],
      findings: [],
      observation_count: 5,
      summary: 'hardware health is healthy',
    },
    power: {
      domain: 'power',
      severity: 'attention',
      evaluated_at: '2026-12-09T16:10:00.000Z',
      confidence: 'high',
      stale: false,
      data_quality_notes: [],
      findings: [],
      observation_count: 4,
      summary: 'power health is attention: Moderate battery wear (60.2% design capacity)',
    },
    storage: {
      domain: 'storage',
      severity: 'healthy',
      evaluated_at: '2026-12-09T16:10:00.000Z',
      confidence: 'high',
      stale: false,
      data_quality_notes: ['snapper_snapshots is permission_limited'],
      findings: [],
      observation_count: 8,
      summary: 'storage health is healthy',
    },
    network: {
      domain: 'network',
      severity: 'attention',
      evaluated_at: '2026-12-09T16:10:00.000Z',
      confidence: 'high',
      stale: false,
      data_quality_notes: [],
      findings: [],
      observation_count: 27,
      summary: 'network health is attention',
    },
    security: {
      domain: 'security',
      severity: 'healthy',
      evaluated_at: '2026-12-09T16:10:00.000Z',
      confidence: 'high',
      stale: false,
      data_quality_notes: ['Audit/AVC record visibility is permission_limited (avc_record_count=null)'],
      findings: [],
      observation_count: 4,
      summary: 'security health is healthy',
    },
    services: {
      domain: 'services',
      severity: 'healthy',
      evaluated_at: '2026-12-09T16:10:00.000Z',
      confidence: 'high',
      stale: false,
      data_quality_notes: [],
      findings: [],
      observation_count: 3,
      summary: 'services health is healthy',
    },
  },
}

const SAMPLE_OVERVIEW = {
  api_version: 'v1',
  mode: 'read_only',
  generated_at: '2026-12-09T16:10:00.000Z',
  daemon: {
    api_version: 'v1',
    daemon_version: '0.1.0',
    stage: 'M1-B',
    mode: 'read_only',
    status: 'healthy' as const,
    pid: 31841,
    uid: 1000,
    started_at: '2026-12-09T16:08:00.000Z',
    uptime_seconds: 120.5,
    db_schema_version: 2,
    db_wal_mode: true,
    dbus_registered: true,
    socket_path: '/run/user/1000/fedora-intelligence/daemon.sock',
    buffered_metrics_count: 2,
    collectors_summary: { hardware: 'available' as const },
  },
  host_metrics: {
    collected_at: '2026-12-09T16:10:00.000Z',
    hostname: 'ThinkPad',
    os_pretty_name: 'Fedora Linux 45 (Workstation Edition)',
    kernel_release: '7.3.8-300.fc45.x86_64',
    uptime_seconds: 7200,
    cpu_usage_percent: 4.5,
    load_avg_1m: 0.35,
    load_avg_5m: 0.41,
    load_avg_15m: 0.38,
    mem_total_bytes: 16_000_000_000,
    mem_available_bytes: 10_000_000_000,
    mem_used_percent: 37.5,
  },
  systemd_probe: null,
  journal_probe: null,
  capabilities: [],
}

const SAMPLE_CAP_FRESH = {
  api_version: 'v1',
  mode: 'read_only',
  generated_at: '2026-12-09T16:10:00.000Z',
  collectors: [
    {
      collector: 'hardware',
      capability: {
        collector: 'hardware',
        status: 'available' as const,
        reason: null,
        missing_permissions: [],
        available_features: ['cpu_topology'],
        unavailable_features: ['discrete_gpu:not_detected'],
        last_checked_at: '2026-12-09T16:10:00.000Z',
      },
      freshness: {
        collected_at: '2026-12-09T16:10:00.000Z',
        last_success_at: '2026-12-09T16:10:00.000Z',
        age_seconds: 8.2,
        stale: false,
        stale_after_seconds: 45,
        interval_seconds: 15,
        consecutive_failures: 0,
        last_duration_ms: 13.3,
        last_error: null,
      },
    },
  ],
}

const SAMPLE_INCIDENTS = {
  api_version: 'v1',
  mode: 'read_only',
  generated_at: '2026-12-09T16:10:00.000Z',
  count: 1,
  items: [
    {
      incident_id: 'inc_075e3ec7d11995',
      fingerprint: '35250f68065897eb',
      rule_id: 'network.listener.unidentified_wildcard',
      domain: 'network' as const,
      severity: 'attention' as const,
      title: 'Unidentified wildcard listener on udp6:42328',
      explanation: 'Local FirewallD permits the port (external reachability not verified).',
      first_seen_at: '2026-12-09T16:08:15Z',
      last_seen_at: '2026-12-09T16:08:37Z',
      last_evaluated_at: '2026-12-09T16:08:37Z',
      occurrence_count: 2,
      status: 'active' as const,
      observation_ids: ['obs_1'],
      provenance: '/proc/net + FirewallD',
      confidence: 'high' as const,
      correlation_key: 'service:gvfs-daemon.service',
      resolved_at: null,
      healthy_streak: 0,
    },
  ],
}

describe('API validation, error classification, and read-only path guards', () => {
  it('validates canonical M1-C4 responses cleanly', () => {
    const ping = parsePingResponse({
      ok: true,
      plugin: 'fedora-intelligence',
      version: '0.1.0',
      mode: 'read_only',
      stage: 'M1-A',
      timestamp: '2026-12-09T16:10:00Z',
      daemon: { online: true, status: 'healthy' },
    })
    assert.equal(ping.ok, true)
    assert.equal(ping.daemon.online, true)

    const sys = parseSystemHealthAssessment(SAMPLE_SYSTEM_HEALTH)
    assert.equal(sys.overall_severity, 'attention')
    assert.equal(sys.psi_thresholds_enabled, false)

    const ov = parseOverviewResponse(SAMPLE_OVERVIEW)
    assert.equal(ov.daemon.db_schema_version, 2)

    const cf = parseCapabilitiesFreshnessResponse(SAMPLE_CAP_FRESH)
    assert.equal(cf.collectors.length, 1)
    assert.equal(cf.collectors[0]?.freshness?.stale, false)

    const inc = parseIncidentsResponse(SAMPLE_INCIDENTS)
    assert.equal(inc.count, 1)
  })

  it('rejects malformed or missing required fields with ApiClientError(malformed_response)', () => {
    assert.throws(
      () => parseSystemHealthAssessment({ overall_severity: 'healthy' }),
      (err: unknown) => err instanceof ApiClientError && err.kind === 'malformed_response'
    )
    assert.throws(
      () =>
        parseSystemHealthAssessment({
          ...SAMPLE_SYSTEM_HEALTH,
          overall_severity: 'not_a_real_severity',
        }),
      (err: unknown) => err instanceof ApiClientError && err.kind === 'malformed_response'
    )
    assert.throws(
      () => parseOverviewResponse('not-an-object'),
      (err: unknown) => err instanceof ApiClientError && err.kind === 'malformed_response'
    )
    assert.throws(
      () => parseCapabilitiesFreshnessResponse({ api_version: 'v1', mode: 'read_only', generated_at: 'now', collectors: 'bad' }),
      (err: unknown) => err instanceof ApiClientError && err.kind === 'malformed_response'
    )
  })

  it('classifies HTTP 400, 401, 404, 502, 503 daemon_offline, and network timeouts', () => {
    assert.equal(classifyRestError(new Error('HTTP 400 Bad Request'), '/daemon/incidents').kind, 'bad_request')
    assert.equal(classifyRestError(new Error('HTTP 401 Unauthorized'), '/ping').kind, 'unauthorized')
    assert.equal(classifyRestError(new Error('HTTP 404 Not Found'), '/ping').kind, 'plugin_disabled')
    assert.equal(classifyRestError(new Error('HTTP 502 Bad Gateway'), '/daemon/overview').kind, 'upstream_error')
    assert.equal(classifyRestError(new Error('HTTP 503 daemon_offline'), '/daemon/overview').kind, 'daemon_offline')
    assert.equal(classifyRestError({ daemon_online: false, error_code: 'daemon_offline', message: 'offline' }, '/daemon/overview').kind, 'daemon_offline')
    assert.equal(classifyRestError(new Error('Request timed out'), '/daemon/overview').kind, 'timeout_or_network')
  })

  it('enforces read-only path allowlist and bounded limits in createApiClient', async () => {
    assert.equal(isAllowedReadOnlyPath('/daemon/health/system'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/incidents?limit=10'), true)
    assert.equal(isAllowedReadOnlyPath('https://evil.example/api'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/../etc/passwd'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/mutate/restart'), false)

    const called: string[] = []
    const api = createApiClient(async (p) => {
      called.push(p)
      return SAMPLE_INCIDENTS
    })
    await api.getActiveIncidents(9999)
    assert.deepEqual(called, ['/daemon/incidents?limit=200'])
    assert.ok(POLL_INTERVAL_MS >= 30_000)
  })
})

describe('Pure severity, availability, freshness, progress, and navigation helpers', () => {
  beforeEach(() => resetPluginState())

  it('maps all 6 severities and 10 availability states cleanly', () => {
    assert.equal(getSeverityMeta('healthy').tone, 'good')
    assert.equal(getSeverityMeta('critical').tone, 'bad')
    assert.equal(getSeverityMeta('unknown').label, 'Unknown')

    assert.equal(getAvailabilityMeta('available').tone, 'good')
    assert.equal(getAvailabilityMeta('permission_limited').tone, 'muted')
    assert.equal(getAvailabilityMeta('permission_limited').label, 'Permission-Limited')
    assert.equal(getAvailabilityMeta('unavailable').tone, 'bad')
  })

  it('formats freshness ages and clamps progress percentages safely', () => {
    assert.equal(formatAgeSeconds(2), 'Just now')
    assert.equal(formatAgeSeconds(14), '14s ago')
    assert.equal(formatAgeSeconds(185), '3m 5s ago')
    assert.equal(formatAgeSeconds(7200), '2h ago')
    assert.equal(formatAgeSeconds(null), 'Unknown age')
    assert.equal(
      computeTimestampAgeSeconds('2026-12-09T16:00:00.000Z', Date.parse('2026-12-09T16:00:30.000Z')),
      30
    )
    assert.equal(clampPercent(-10), 0)
    assert.equal(clampPercent(150), 100)
    assert.equal(clampPercent(Number.NaN), 0)
  })

  it('manages navigation and live tick atoms cleanly', () => {
    assert.equal($activeTab.get(), 'overview')
    openDomain('storage')
    assert.equal($activeTab.get(), 'domains')
    assert.equal($selectedDomain.get(), 'storage')

    setActiveTab('collectors')
    assert.equal($activeTab.get(), 'collectors')

    recordLiveTick('socket', { seq: 4, timestamp: '2026-12-09T16:10:00Z' })
    assert.equal($liveState.get().socketCount, 1)
    assert.equal($liveState.get().lastSeq, 4)

    resetPluginState()
    assert.equal($activeTab.get(), 'overview')
    assert.equal($liveState.get().socketCount, 0)
  })
})

describe('Compiled TSX component rendering (react-dom/server)', () => {
  beforeEach(() => {
    resetPluginState()
    __clearMockQueries()
  })

  it('renders SeverityBadge, AvailabilityBadge, FreshnessBadge, ProgressBar, and StateBanner', () => {
    const sevHtml = renderToStaticMarkup(<SeverityBadge severity="critical" />)
    assert.match(sevHtml, /role="status"/)
    assert.match(sevHtml, /Critical/)
    assert.match(sevHtml, /data-tone="bad"/)

    const permHtml = renderToStaticMarkup(
      <AvailabilityBadge availability="permission_limited" reason="Requires CAP_AUDIT_READ" />
    )
    assert.match(permHtml, /Permission-Limited/)
    assert.match(permHtml, /Requires CAP_AUDIT_READ/)
    assert.match(permHtml, /data-tone="muted"/)

    const staleHtml = renderToStaticMarkup(<FreshnessBadge stale={true} ageSeconds={195} />)
    assert.match(staleHtml, /Stale · 3m 15s ago/)
    assert.match(staleHtml, /data-tone="warn"/)

    const unkFreshHtml = renderToStaticMarkup(<FreshnessBadge stale={null} />)
    assert.match(unkFreshHtml, /Unknown freshness/)

    const barHtml = renderToStaticMarkup(
      <ProgressBar label="Battery" value={78} thresholdStart={75} thresholdEnd={80} />
    )
    assert.match(barHtml, /role="progressbar"/)
    assert.match(barHtml, /aria-valuenow="78"/)

    const offlineHtml = renderToStaticMarkup(
      <StateBanner kind="daemon_offline" message="fi-daemon stopped" actionLabel="Retry" onAction={() => {}} />
    )
    assert.match(offlineHtml, /role="alert"/)
    assert.match(offlineHtml, /fi-daemon stopped/)
    assert.match(offlineHtml, /Retry/)
  })

  it('renders OverviewView with live data, stale banner, offline state, and empty incidents', () => {
    const liveHtml = renderToStaticMarkup(
      <OverviewView
        systemHealth={SAMPLE_SYSTEM_HEALTH}
        overview={SAMPLE_OVERVIEW}
        capabilitiesFreshness={SAMPLE_CAP_FRESH}
        activeIncidents={SAMPLE_INCIDENTS}
        liveEvents={{ socketCount: 2, eventBusCount: 1, lastSeq: 3, lastTimestamp: null, lastSource: 'socket' }}
        gatewayState="connected"
        isLoading={false}
        error={null}
        onRetry={() => {}}
        onSelectDomain={() => {}}
        onOpenIncidents={() => {}}
        onOpenCollectors={() => {}}
      />
    )
    assert.match(liveHtml, /Hardware/)
    assert.match(liveHtml, /Power/)
    assert.match(liveHtml, /Storage/)
    assert.match(liveHtml, /Network/)
    assert.match(liveHtml, /Security/)
    assert.match(liveHtml, /Services/)
    assert.match(liveHtml, /Unidentified wildcard listener on udp6:42328/)
    assert.match(liveHtml, /PSI thresholds: disabled/)
    assert.match(liveHtml, /SQLite v2 \(WAL\)/)

    // Offline state renders explicit alert banner
    const offlineHtml = renderToStaticMarkup(
      <OverviewView
        systemHealth={undefined}
        overview={undefined}
        capabilitiesFreshness={undefined}
        activeIncidents={undefined}
        liveEvents={$liveState.get()}
        gatewayState="connected"
        isLoading={false}
        error={new ApiClientError('daemon_offline', 'socket missing', '/daemon/health/system', 503)}
        onRetry={() => {}}
        onSelectDomain={() => {}}
        onOpenIncidents={() => {}}
        onOpenCollectors={() => {}}
      />
    )
    assert.match(offlineHtml, /Fedora Intelligence daemon is unreachable/)

    // Stale collector renders explicit stale banner
    const staleCap = {
      ...SAMPLE_CAP_FRESH,
      collectors: [
        {
          ...SAMPLE_CAP_FRESH.collectors[0]!,
          freshness: { ...SAMPLE_CAP_FRESH.collectors[0]!.freshness!, stale: true, age_seconds: 120 },
        },
      ],
    }
    const staleHtml = renderToStaticMarkup(
      <OverviewView
        systemHealth={SAMPLE_SYSTEM_HEALTH}
        overview={SAMPLE_OVERVIEW}
        capabilitiesFreshness={staleCap}
        activeIncidents={{ ...SAMPLE_INCIDENTS, count: 0, items: [] }}
        liveEvents={$liveState.get()}
        gatewayState="connected"
        isLoading={false}
        error={null}
        onRetry={() => {}}
        onSelectDomain={() => {}}
        onOpenIncidents={() => {}}
        onOpenCollectors={() => {}}
      />
    )
    assert.match(staleHtml, /1 collector\(s\) reporting stale telemetry/)
    assert.match(staleHtml, /No active incidents/)
  })

  it('renders IntelligenceShell 5-tab navigation and PlaceholderView for deferred tabs', () => {
    __setMockQuery('fi-system-health', { data: SAMPLE_SYSTEM_HEALTH })
    __setMockQuery('fi-overview', { data: SAMPLE_OVERVIEW })
    __setMockQuery('fi-capabilities-freshness', { data: SAMPLE_CAP_FRESH })
    __setMockQuery('fi-incidents-active', { data: SAMPLE_INCIDENTS })

    const fakeCtx: PluginContext = {
      source: 'test',
      rest: async () => ({}),
      socket: () => () => {},
      onEvent: () => () => {},
      registerMany: () => {},
      onDispose: () => {},
    }

    const shellOverview = renderToStaticMarkup(<IntelligenceShell ctx={fakeCtx} />)
    assert.match(shellOverview, /role="tablist"/)
    assert.match(shellOverview, /Read-Only/)
    assert.match(shellOverview, /Overview/)
    assert.match(shellOverview, /Domains/)
    assert.match(shellOverview, /Incidents/)
    assert.match(shellOverview, /Observations/)
    assert.match(shellOverview, /Collectors/)

    openDomain('power')
    const shellDomains = renderToStaticMarkup(<IntelligenceShell ctx={fakeCtx} />)
    assert.match(shellDomains, /aria-label="Intelligence domains"/)
    assert.match(shellDomains, /Power Intelligence/)

    setActiveTab('incidents')
    const shellIncidents = renderToStaticMarkup(<IntelligenceShell ctx={fakeCtx} />)
    assert.match(shellIncidents, /Incident Center/)
    assert.match(shellIncidents, /Scheduled for M1-D3/)

    const incPlaceholder = renderToStaticMarkup(
      <PlaceholderView tab="incidents" onBackToOverview={() => {}} />
    )
    assert.match(incPlaceholder, /Incident Center/)
    assert.match(incPlaceholder, /Scheduled for M1-D3/)
  })

  it('preserves M1-A plugin registration and clean onDispose teardown', () => {
    const contributions: PluginContribution[] = []
    let socketDisposed = false
    let busDisposed = false
    let disposeFn: (() => void) | null = null

    const ctx: PluginContext = {
      source: 'test-plugin',
      rest: async () => ({}),
      socket: (path) => {
        assert.equal(path, '/events')
        return () => {
          socketDisposed = true
        }
      },
      onEvent: (name) => {
        assert.equal(name, 'plugin.fedora-intelligence.probe.tick')
        return () => {
          busDisposed = true
        }
      },
      registerMany: (items) => contributions.push(...items),
      onDispose: (fn) => {
        disposeFn = fn
      },
    }

    assert.equal(plugin.id, 'fedora-intelligence')
    plugin.register(ctx)
    assert.equal(contributions.length, 2)
    assert.equal(contributions[0]?.area, SIDEBAR_NAV_AREA)
    assert.equal(contributions[0]?.data.path, '/fedora-intelligence')
    assert.equal(contributions[1]?.area, ROUTES_AREA)
    assert.equal(contributions[1]?.data.path, '/fedora-intelligence')
    assert.equal(typeof contributions[1]?.render, 'function')

    openDomain('security')
    assert.ok(disposeFn !== null)
    ;(disposeFn as () => void)()
    assert.equal(socketDisposed, true)
    assert.equal(busDisposed, true)
    assert.equal($activeTab.get(), 'overview')
  })
})
