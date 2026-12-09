/**
 * M1-D2 automated unit & compiled TSX component tests (Node built-in `node:test`).
 * Covers extended read-only API validation, domain polling cadences, formatter/redaction
 * helpers, enhanced OverviewView, DomainsView, and all 6 domain intelligence views
 * using exact canonical M1-C4 backend response shapes.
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

import { createApiClient, isAllowedReadOnlyPath } from '../src/api/client'
import { DOMAIN_POLL_INTERVAL_MS, JOURNAL_POLL_INTERVAL_MS } from '../src/api/queries'
import {
  ApiClientError,
  type DomainHealthResponse,
  type JournalProbeResponse,
  type NormalizedObservation,
  type OverviewResponse,
  type SystemHealthAssessment,
} from '../src/api/types'
import {
  parseDomainHealthResponse,
  parseJournalProbeResponse,
  parseObservationsResponse,
} from '../src/api/validation'
import {
  formatBytes,
  formatFeatureName,
  formatMhz,
  formatPercent,
  formatTempC,
  formatUptime,
  redactSensitiveEntries,
  summarizeObservationValue,
} from '../src/components/formatters'
import { resetPluginState, setActiveTab } from '../src/state/navigation'
import { DomainsView } from '../src/views/DomainsView'
import { IntelligenceShell } from '../src/views/IntelligenceShell'
import { OverviewView } from '../src/views/OverviewView'
import { HardwareView } from '../src/views/domains/HardwareView'
import { NetworkView } from '../src/views/domains/NetworkView'
import { PowerView } from '../src/views/domains/PowerView'
import { SecurityView } from '../src/views/domains/SecurityView'
import { ServicesView } from '../src/views/domains/ServicesView'
import { StorageView } from '../src/views/domains/StorageView'

const FRESH = {
  collected_at: '2026-12-09T17:10:00.000Z',
  last_success_at: '2026-12-09T17:10:00.000Z',
  age_seconds: 12,
  stale: false,
  stale_after_seconds: 90,
  interval_seconds: 30,
  consecutive_failures: 0,
  last_duration_ms: 11.4,
  last_error: null,
}

function makeObs(
  overrides: Partial<NormalizedObservation> &
    Pick<NormalizedObservation, 'domain' | 'feature' | 'value'>
): NormalizedObservation {
  return {
    observation_id: `obs_${overrides.domain}_${overrides.feature}`,
    domain: overrides.domain,
    feature: overrides.feature,
    observation_type: overrides.observation_type ?? 'state',
    value: overrides.value,
    unit: overrides.unit ?? null,
    collected_at: overrides.collected_at ?? '2026-12-09T17:10:00.000Z',
    source_timestamp: overrides.source_timestamp ?? '2026-12-09T17:10:00.000Z',
    source_collector: overrides.source_collector ?? overrides.domain,
    availability: overrides.availability ?? 'available',
    availability_reason: overrides.availability_reason ?? null,
    freshness: overrides.freshness ?? FRESH,
    confidence: overrides.confidence ?? 'high',
    provenance: overrides.provenance ?? 'test-fixture',
    correlation_key: overrides.correlation_key ?? null,
    fingerprint: overrides.fingerprint ?? 'fp_test',
  }
}

const SAMPLE_JOURNAL_PROBE: JournalProbeResponse = {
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
    effective_groups: ['husain', 'wheel'],
    boot_id: 'boot-test-1',
  },
  capability: {
    collector: 'journal_probe',
    status: 'available',
    reason: 'System journal disabled by policy (FI_JOURNAL_SCOPE=user_only)',
    missing_permissions: [],
    available_features: ['user_journal_read'],
    unavailable_features: ['system_journal_read:disabled_by_policy'],
    last_checked_at: '2026-12-09T17:10:00.000Z',
  },
}

const SAMPLE_OVERVIEW: OverviewResponse = {
  api_version: 'v1',
  mode: 'read_only',
  generated_at: '2026-12-09T17:10:00.000Z',
  daemon: {
    api_version: 'v1',
    daemon_version: '0.1.0',
    stage: 'M1-B',
    mode: 'read_only',
    status: 'healthy',
    pid: 31841,
    uid: 1000,
    started_at: '2026-12-09T16:00:00.000Z',
    uptime_seconds: 4200,
    db_schema_version: 2,
    db_wal_mode: true,
    dbus_registered: true,
    socket_path: '/run/user/1000/fedora-intelligence/daemon.sock',
    buffered_metrics_count: 10,
    collectors_summary: { hardware: 'available', power: 'available' },
  },
  host_metrics: {
    collected_at: '2026-12-09T17:10:00.000Z',
    hostname: 'ThinkPad',
    os_pretty_name: 'Fedora Linux 45 (Workstation Edition)',
    kernel_release: '7.3.8-300.fc45.x86_64',
    uptime_seconds: 9000,
    cpu_usage_percent: 6.2,
    load_avg_1m: 0.42,
    load_avg_5m: 0.39,
    load_avg_15m: 0.35,
    mem_total_bytes: 16 * 1024 ** 3,
    mem_available_bytes: 10 * 1024 ** 3,
    mem_used_percent: 37.5,
  },
  systemd_probe: {
    collected_at: '2026-12-09T17:10:00.000Z',
    system_bus_reachable: true,
    user_bus_reachable: true,
    system_state: 'running',
    failed_system_units_count: 0,
    failed_user_units_count: 0,
    hermes_gateway_active_state: 'active',
    hermes_gateway_sub_state: 'running',
  },
  journal_probe: SAMPLE_JOURNAL_PROBE.probe,
  capabilities: [],
}

describe('M1-D2 read-only API validation, path allowlist, and polling cadences', () => {
  it('enforces M1-D2 read-only route allowlist and rejects invalid domains or traversals', () => {
    assert.equal(isAllowedReadOnlyPath('/daemon/health/domains/hardware'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/health/domains/services'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/observations?domain=power&limit=100'), true)
    assert.equal(isAllowedReadOnlyPath('/daemon/probes/journal'), true)

    assert.equal(isAllowedReadOnlyPath('/daemon/health/domains/evil'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/health/domains/../status'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/observations?domain=root'), false)
    assert.equal(isAllowedReadOnlyPath('/daemon/actions/restart'), false)
  })

  it('validates domain health, observations, and journal probe contracts strictly', () => {
    const domainHealth = parseDomainHealthResponse({
      api_version: 'v1',
      mode: 'read_only',
      generated_at: '2026-12-09T17:10:00.000Z',
      assessment: {
        domain: 'power',
        severity: 'attention',
        evaluated_at: '2026-12-09T17:10:00.000Z',
        confidence: 'high',
        stale: false,
        data_quality_notes: [],
        findings: [
          {
            rule_id: 'power.battery.wear_moderate',
            domain: 'power',
            severity: 'attention',
            is_incident_candidate: false,
            title: 'Moderate battery wear (60.2% design capacity)',
            explanation: 'Capacity is 60.21% of design after 449 cycles.',
            observation_ids: ['obs_power_battery_health'],
            provenance: 'UPower',
            confidence: 'high',
            correlation_key: 'battery:BAT0',
            fingerprint: 'fp_bat_wear',
            evidence: { health_percent: 60.21 },
          },
        ],
        observation_count: 4,
        summary: 'power health is attention',
      },
    })
    assert.equal(domainHealth.assessment.domain, 'power')
    assert.equal(domainHealth.assessment.findings[0]?.is_incident_candidate, false)

    const obsResp = parseObservationsResponse({
      api_version: 'v1',
      mode: 'read_only',
      generated_at: '2026-12-09T17:10:00.000Z',
      count: 1,
      items: [makeObs({ domain: 'power', feature: 'battery_charge', value: { percentage: 78 } })],
    })
    assert.equal(obsResp.count, 1)
    assert.equal(obsResp.items[0]?.availability, 'available')

    const jp = parseJournalProbeResponse(SAMPLE_JOURNAL_PROBE)
    assert.equal(jp.probe?.journal_scope, 'user_only')
    assert.equal(jp.probe?.data_threshold_bytes, 256)

    // Reject malformed payloads
    assert.throws(
      () =>
        parseObservationsResponse({
          api_version: 'v1',
          mode: 'read_only',
          generated_at: 'now',
          count: 1,
          items: [{ ...makeObs({ domain: 'power', feature: 'x', value: 1 }), availability: 'bogus' }],
        }),
      (err: unknown) => err instanceof ApiClientError && err.kind === 'malformed_response'
    )
    assert.throws(
      () =>
        parseDomainHealthResponse({
          api_version: 'v1',
          mode: 'read_only',
          generated_at: 'now',
          assessment: { domain: 'power' },
        }),
      (err: unknown) => err instanceof ApiClientError && err.kind === 'malformed_response'
    )
    assert.throws(
      () =>
        parseJournalProbeResponse({
          api_version: 'v1',
          mode: 'read_only',
          generated_at: 'now',
          probe: {},
        }),
      (err: unknown) => err instanceof ApiClientError && err.kind === 'malformed_response'
    )
  })

  it('bounds observation limits to 500 and uses exact backend-aligned polling intervals', async () => {
    const called: string[] = []
    const api = createApiClient(async (p) => {
      called.push(p)
      return {
        api_version: 'v1',
        mode: 'read_only',
        generated_at: '2026-12-09T17:10:00.000Z',
        count: 0,
        items: [],
      }
    })
    await api.getDomainObservations('storage', 999)
    assert.deepEqual(called, ['/daemon/observations?domain=storage&limit=500'])

    assert.equal(DOMAIN_POLL_INTERVAL_MS.hardware, 15_000)
    assert.equal(DOMAIN_POLL_INTERVAL_MS.power, 30_000)
    assert.equal(DOMAIN_POLL_INTERVAL_MS.storage, 300_000)
    assert.equal(DOMAIN_POLL_INTERVAL_MS.network, 60_000)
    assert.equal(DOMAIN_POLL_INTERVAL_MS.security, 60_000)
    assert.equal(DOMAIN_POLL_INTERVAL_MS.services, 30_000)
    assert.equal(JOURNAL_POLL_INTERVAL_MS, 300_000)
  })

  it('disables Overview-only and Domains-only polling when a deferred M1-D3 tab is active', () => {
    resetPluginState()
    __clearMockQueries()
    setActiveTab('collectors')

    const fakeCtx: PluginContext = {
      source: 'test',
      rest: async () => ({}),
      socket: () => () => {},
      onEvent: () => () => {},
      registerMany: () => {},
      onDispose: () => {},
    }

    renderToStaticMarkup(<IntelligenceShell ctx={fakeCtx} />)
    const calls = __getRecordedQueries()
    const byKey = new Map(calls.map((c) => [String(c.queryKey[1]), c]))
    assert.equal(byKey.get('fi-overview')?.enabled, false)
    assert.equal(byKey.get('fi-overview')?.refetchInterval, false)
    assert.equal(byKey.get('fi-capabilities-freshness')?.enabled, false)
    assert.equal(byKey.get('fi-capabilities-freshness')?.refetchInterval, false)
    assert.equal(byKey.get('fi-incidents-active')?.enabled, false)
    assert.equal(byKey.get('fi-incidents-active')?.refetchInterval, false)
    // Header health badge and lightweight ping remain active
    assert.equal(byKey.get('fi-system-health')?.enabled, true)
    assert.equal(byKey.get('fi-ping')?.enabled, true)
  })
})

describe('M1-D2 formatters, sensitivity redaction, and non-zero unavailable summaries', () => {
  it('formats bytes, uptime, temps, percents, MHz, and feature names cleanly', () => {
    assert.equal(formatBytes(0), '0 B')
    assert.equal(formatBytes(16 * 1024 ** 3), '16.0 GiB')
    assert.equal(formatBytes(null), 'Unavailable')
    assert.equal(formatUptime(9000), '2h 30m')
    assert.equal(formatUptime(100_000), '1d 3h')
    assert.equal(formatTempC(48.5), '48.5 °C')
    assert.equal(formatTempC(null), 'Unavailable')
    assert.equal(formatPercent(60.21), '60.2%')
    assert.equal(formatMhz(2712.4), '2.71 GHz')
    assert.equal(formatMhz(800), '800 MHz')
    assert.equal(formatFeatureName('mount_usage:/var/home'), 'Mount /var/home')
  })

  it('redacts sensitive-looking keys and never turns null or permission_limited values into zero', () => {
    const pairs = redactSensitiveEntries({ ssid: 'HomeNet', psk: 'super-secret', api_token: 'tok_123' })
    const map = Object.fromEntries(pairs)
    assert.equal(map.ssid, 'HomeNet')
    assert.equal(map.psk, '[redacted]')
    assert.equal(map.api_token, '[redacted]')

    assert.equal(
      summarizeObservationValue(
        makeObs({ domain: 'security', feature: 'audit_avc_visibility', value: null, availability: 'permission_limited' })
      ),
      'Permission-limited (unavailable)'
    )
    assert.equal(
      summarizeObservationValue(
        makeObs({ domain: 'hardware', feature: 'discrete_gpu', value: null, availability: 'not_detected' })
      ),
      'Not detected'
    )
  })
})

describe('M1-D2 domain intelligence views and enhanced Overview (react-dom/server)', () => {
  beforeEach(() => {
    resetPluginState()
    __clearMockQueries()
  })

  it('renders enhanced OverviewView with uptime, RAM used/free, per-domain incident counts, and heartbeat note', () => {
    const sysHealth: SystemHealthAssessment = {
      api_version: 'v1',
      mode: 'read_only',
      evaluated_at: '2026-12-09T17:10:00.000Z',
      overall_severity: 'attention',
      confidence: 'high',
      psi_thresholds_enabled: false,
      active_incident_count: 1,
      summary: 'System health is attention',
      domains: {
        hardware: { domain: 'hardware', severity: 'healthy', evaluated_at: '2026-12-09T17:10:00.000Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 5, summary: 'Healthy' },
        power: { domain: 'power', severity: 'attention', evaluated_at: '2026-12-09T17:10:00.000Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 4, summary: 'Moderate wear' },
        storage: { domain: 'storage', severity: 'healthy', evaluated_at: '2026-12-09T17:10:00.000Z', confidence: 'high', stale: false, data_quality_notes: ['snapper permission_limited'], findings: [], observation_count: 8, summary: 'Healthy' },
        network: { domain: 'network', severity: 'attention', evaluated_at: '2026-12-09T17:10:00.000Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 12, summary: 'Listener attention' },
        security: { domain: 'security', severity: 'healthy', evaluated_at: '2026-12-09T17:10:00.000Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 4, summary: 'Healthy' },
        services: { domain: 'services', severity: 'healthy', evaluated_at: '2026-12-09T17:10:00.000Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 3, summary: 'Healthy' },
      },
    }

    const html = renderToStaticMarkup(
      <OverviewView
        systemHealth={sysHealth}
        overview={SAMPLE_OVERVIEW}
        capabilitiesFreshness={undefined}
        activeIncidents={{
          api_version: 'v1',
          mode: 'read_only',
          generated_at: '2026-12-09T17:10:00.000Z',
          count: 1,
          items: [
            {
              incident_id: 'inc_1',
              fingerprint: 'fp_1',
              rule_id: 'network.listener.unidentified_wildcard',
              domain: 'network',
              severity: 'attention',
              title: 'Unidentified wildcard listener',
              explanation: 'Permitted by FirewallD',
              first_seen_at: '2026-12-09T17:00:00Z',
              last_seen_at: '2026-12-09T17:10:00Z',
              last_evaluated_at: '2026-12-09T17:10:00Z',
              occurrence_count: 2,
              status: 'active',
              observation_ids: [],
              provenance: 'test',
              confidence: 'high',
              correlation_key: null,
              resolved_at: null,
              healthy_streak: 0,
            },
          ],
        }}
        liveEvents={{ socketCount: 3, eventBusCount: 1, lastSeq: 3, lastTimestamp: null, lastSource: 'socket' }}
        gatewayState="connected"
        isLoading={false}
        error={null}
        onRetry={() => {}}
        onSelectDomain={() => {}}
        onOpenIncidents={() => {}}
        onOpenCollectors={() => {}}
      />
    )
    assert.match(html, /2h 30m/)
    assert.match(html, /6\.0 GiB used/)
    assert.match(html, /10\.0 GiB free/)
    assert.match(html, /12 obs · 1 inc/)
    assert.match(html, /confirm plugin liveness only/i)
    assert.match(html, /Gateway: connected/)
  })

  it('renders HardwareView with CPU scaling, temps, 0 RPM auto fan non-fault, memory, and normal discrete_gpu not_detected', () => {
    const obs: NormalizedObservation[] = [
      makeObs({ domain: 'hardware', feature: 'cpu_package_temp', observation_type: 'metric', value: 48.0, unit: 'celsius' }),
      makeObs({
        domain: 'hardware',
        feature: 'thermal_sensors_max',
        value: { temp_c: 49.0, label: 'Package id 0', driver: 'coretemp', sensor_count: 6, filtered_count: 2 },
      }),
      makeObs({
        domain: 'hardware',
        feature: 'fan_telemetry',
        value: [{ driver: 'thinkpad', rpm: 0, level: 'auto' }],
      }),
      makeObs({
        domain: 'hardware',
        feature: 'discrete_gpu',
        value: { detected: false, drm_cards: ['card1'], drivers: ['i915'] },
        availability: 'not_detected',
        availability_reason: 'No discrete GPU detected on this hardware',
      }),
      makeObs({
        domain: 'hardware',
        feature: 'cpu_scaling',
        value: {
          model_name: 'Intel(R) Core(TM) i7-7600U CPU @ 2.80GHz',
          vendor_id: 'GenuineIntel',
          architecture: 'x86_64',
          physical_cores: 2,
          logical_cpus: 4,
          current_freq_mhz: 1850,
          min_freq_mhz: 400,
          max_freq_mhz: 3900,
          scaling_governor: 'powersave',
          scaling_driver: 'intel_pstate',
          energy_performance_preference: 'balance_performance',
        },
      }),
    ]
    const html = renderToStaticMarkup(
      <HardwareView observations={obs} hostMetrics={SAMPLE_OVERVIEW.host_metrics} />
    )
    assert.match(html, /Intel\(R\) Core\(TM\) i7-7600U/)
    assert.match(html, /2 cores \/ 4 threads/)
    assert.match(html, /intel_pstate/)
    assert.match(html, /48\.0 °C/)
    assert.match(html, /49\.0 °C/)
    assert.match(html, /0 RPM/)
    assert.match(html, /0 RPM idle under auto control is normal/)
    assert.match(html, /16\.0 GiB/)
    assert.match(html, /Not Detected/)
    assert.match(html, /Integrated graphics only/)
  })

  it('renders PowerView distinguishing 75-80% threshold pause (normal) from 60.21% battery wear, read-only profile, and no-battery state', () => {
    const obs: NormalizedObservation[] = [
      makeObs({ domain: 'power', feature: 'ac_power', value: true }),
      makeObs({
        domain: 'power',
        feature: 'battery_charge',
        value: {
          percentage: 78,
          charge_state: 'threshold_controlled',
          raw_status: 'Not charging',
          on_ac_power: true,
          threshold_controlled_pause: true,
          charge_start_threshold: 75,
          charge_end_threshold: 80,
        },
      }),
      makeObs({
        domain: 'power',
        feature: 'battery_health',
        value: {
          health_percent: 60.21,
          cycle_count: 449,
          energy_full_wh: 34.32,
          energy_full_design_wh: 57.0,
        },
      }),
      makeObs({
        domain: 'power',
        feature: 'power_profile',
        value: {
          active_profile: 'balanced',
          available_profiles: ['power-saver', 'balanced', 'performance'],
          driver: 'platform_profile',
        },
      }),
    ]
    const html = renderToStaticMarkup(<PowerView observations={obs} />)
    assert.match(html, /78%/)
    assert.match(html, /Threshold-Controlled Pause/)
    assert.match(html, /AC Connected/)
    assert.match(html, /Thresholds: 75% – 80%/)
    assert.match(html, /expected protective behavior, not a fault/i)
    assert.match(html, /60\.21%/)
    assert.match(html, /449 cycles/)
    assert.match(html, /balanced/)
    assert.match(html, /Read-only observation/)
    assert.doesNotMatch(html, /SetProfile|HoldProfile|Change Profile/i)

    const noBatHtml = renderToStaticMarkup(
      <PowerView
        observations={[
          makeObs({
            domain: 'power',
            feature: 'battery_charge',
            value: null,
            availability: 'not_detected',
            availability_reason: 'No battery detected',
          }),
        ]}
      />
    )
    assert.match(noBatHtml, /No battery detected/)
  })

  it('renders StorageView with NVMe SMART, historical media_errors attention note, mounts, and Snapper/Btrfs permission_limited', () => {
    const obs: NormalizedObservation[] = [
      makeObs({
        domain: 'storage',
        feature: 'nvme_smart:Samsung SSD 990 PRO 1TB',
        value: {
          model: 'Samsung SSD 990 PRO 1TB',
          smart: {
            temperature_c: 40,
            warning_temp_c: 82,
            available_spare_percent: 100,
            spare_threshold_percent: 10,
            percent_used: 1,
            media_errors: 2,
            critical_warnings: [],
            power_on_hours: 120,
            total_data_read_bytes: 500 * 1024 ** 3,
            total_data_written_bytes: 300 * 1024 ** 3,
          },
          health: {
            classification: 'attention',
            notes: ['Historical media errors > 0 without critical warning flags'],
          },
        },
      }),
      makeObs({
        domain: 'storage',
        feature: 'mount_usage:/',
        observation_type: 'metric',
        value: {
          mountpoint: '/',
          fstype: 'btrfs',
          device: '/dev/nvme0n1p3',
          used_percent: 42.3,
          used_bytes: 420 * 1024 ** 3,
          total_bytes: 950 * 1024 ** 3,
          available_bytes: 530 * 1024 ** 3,
        },
        unit: 'percent',
      }),
      makeObs({
        domain: 'storage',
        feature: 'snapper_snapshots',
        value: { configs: [{ config_name: 'root', subvolume: '/' }], snapshot_count: null },
        availability: 'permission_limited',
        availability_reason: 'Snapper ListSnapshots requires elevated D-Bus privileges',
      }),
      makeObs({
        domain: 'storage',
        feature: 'btrfs_chunk_detail',
        value: null,
        availability: 'permission_limited',
        availability_reason: 'Btrfs chunk detail requires root',
      }),
    ]
    const html = renderToStaticMarkup(<StorageView observations={obs} />)
    assert.match(html, /Samsung SSD 990 PRO 1TB/)
    assert.match(html, /40\.0 °C/)
    assert.match(html, /Historical counter only \(not critical alone\)/)
    assert.match(html, /42\.3% \(530\.0 GiB free\)/)
    assert.match(html, /Unavailable \(permission-limited — not zero\)/)
    assert.match(html, /Permission-Limited/)
  })

  it('renders NetworkView classifying Hermes TCP 9120 as known_expected_application and keeping external reachability unverified', () => {
    const obs: NormalizedObservation[] = [
      makeObs({
        domain: 'network',
        feature: 'network_connectivity',
        value: {
          state: 'connected_global',
          connectivity: 'full',
          active_connection_count: 2,
          tailscale_present: true,
        },
      }),
      makeObs({
        domain: 'network',
        feature: 'dns_status',
        value: {
          service_available: true,
          server_count: 2,
          search_domains: ['tail.ts.net'],
          stub_listener: 'yes',
          dnssec: 'no',
        },
      }),
      makeObs({
        domain: 'network',
        feature: 'firewall_status',
        value: {
          running: true,
          default_zone: 'FedoraWorkstation',
          active_zones: ['FedoraWorkstation', 'trusted'],
        },
      }),
      makeObs({
        domain: 'network',
        feature: 'listener:tcp:0.0.0.0:9120',
        value: {
          protocol: 'tcp',
          bind_address: '0.0.0.0',
          port: 9120,
          classification: 'known_expected_application',
          application_label: 'Hermes Webapp',
          attribution_availability: 'available',
          process_name: 'hermes',
          unit_name: 'hermes-gateway.service',
          firewall_permits_port: true,
          firewall_permitted_zones: ['FedoraWorkstation', 'trusted'],
          potential_interfaces: ['wlp4s0', 'tailscale0'],
          external_reachability_verified: false,
          notes: ['Known Hermes Webapp endpoint; Tailscale Serve proxies tailnet endpoint to localhost.'],
        },
      }),
      makeObs({
        domain: 'network',
        feature: 'listener:tcp:0.0.0.0:631',
        value: {
          protocol: 'tcp',
          bind_address: '0.0.0.0',
          port: 631,
          classification: 'permission_limited_listener',
          attribution_availability: 'permission_limited',
          owner_uid: 0,
          firewall_permits_port: false,
          firewall_permitted_zones: [],
          potential_interfaces: ['wlp4s0'],
          external_reachability_verified: false,
        },
      }),
    ]
    const html = renderToStaticMarkup(<NetworkView observations={obs} />)
    assert.match(html, /connected_global/)
    assert.match(html, /Tailscale active/)
    assert.match(html, /2 resolver\(s\)/)
    assert.match(html, /Active \(FedoraWorkstation\)/)
    assert.match(html, /Known Expected Application \(Info\)/)
    assert.match(html, /hermes \(hermes-gateway\.service\)/)
    assert.match(html, /External reachability: Not verified/)
    assert.match(html, /Permission-Limited Attribution/)
    assert.match(html, /Permission-limited \(UID 0\)/)
  })

  it('renders SecurityView with SELinux observed vs configured, AVC permission_limited, and user_only journal policy', () => {
    const obs: NormalizedObservation[] = [
      makeObs({
        domain: 'security',
        feature: 'selinux_status',
        value: {
          enabled: true,
          mode: 'enforcing',
          configured_mode: 'enforcing',
          policy_type: 'targeted',
          policy_version: 33,
          selinuxfs_mounted: true,
        },
      }),
      makeObs({
        domain: 'security',
        feature: 'audit_avc_visibility',
        value: {
          audit_service_active_state: 'active',
          audit_service_availability: 'available',
          avc_record_count: null,
        },
        availability: 'permission_limited',
        availability_reason: 'Audit log access requires CAP_AUDIT_READ',
      }),
      makeObs({
        domain: 'security',
        feature: 'kernel_security_posture',
        value: {
          lockdown_mode: 'integrity',
          kptr_restrict: 1,
          yama_ptrace_scope: 1,
          unprivileged_bpf_disabled: 2,
          security_mounts: ['securityfs', 'selinuxfs'],
        },
      }),
      makeObs({
        domain: 'security',
        feature: 'listener_exposure_summary',
        value: {
          total_listeners: 12,
          known_expected_count: 1,
          loopback_only_count: 8,
          unidentified_wildcard_count: 1,
          permission_limited_attribution_count: 2,
        },
      }),
    ]
    const html = renderToStaticMarkup(
      <SecurityView
        observations={obs}
        journalProbe={SAMPLE_JOURNAL_PROBE}
        onOpenNetwork={() => {}}
      />
    )
    assert.match(html, /enforcing/)
    assert.match(html, /targeted/)
    assert.match(html, /Mounted/)
    assert.match(html, /auditd\.service:.*active/)
    assert.match(html, /Unavailable \(permission-limited — not zero\)/)
    assert.match(html, /FI_JOURNAL_SCOPE=user_only/)
    assert.match(html, /Payload cap: 256 bytes/)
    assert.match(html, /Disabled by policy \(user_only\)/)
    assert.match(html, /Lockdown mode: integrity/)
  })

  it('renders ServicesView separating system/user managers, showing Hermes Gateway, failed units, and zero control buttons', () => {
    const obs: NormalizedObservation[] = [
      makeObs({
        domain: 'services',
        feature: 'systemd_manager:system',
        value: {
          scope: 'system',
          manager_state: 'running',
          running_count: 95,
          loaded_count: 240,
          active_count: 185,
          service_count: 120,
          failed_count: 0,
        },
      }),
      makeObs({
        domain: 'services',
        feature: 'systemd_manager:user',
        value: {
          scope: 'user',
          manager_state: 'running',
          running_count: 42,
          loaded_count: 92,
          active_count: 74,
          service_count: 50,
          failed_count: 1,
        },
      }),
      makeObs({
        domain: 'services',
        feature: 'systemd_failed_unit:user:example-sync.service',
        value: {
          scope: 'user',
          name: 'example-sync.service',
          active_state: 'failed',
          sub_state: 'failed',
          description: 'Example user sync',
        },
      }),
      makeObs({
        domain: 'services',
        feature: 'process_attribution',
        value: { other_uid_visible: false },
        availability: 'permission_limited',
        availability_reason: 'Processes owned by other UIDs are hidden under unprivileged user daemon',
      }),
    ]
    const html = renderToStaticMarkup(
      <ServicesView observations={obs} systemdProbe={SAMPLE_OVERVIEW.systemd_probe} />
    )
    assert.match(html, /System Service Manager/)
    assert.match(html, /Current User Service Manager/)
    assert.match(html, /hermes-gateway\.service: active \(running\)/)
    assert.match(html, /example-sync\.service/)
    assert.match(html, /Other-UID service process attribution is permission-limited/)
    assert.doesNotMatch(html, /<button/i)
  })

  it('renders DomainsView with 6-domain tablist, stale banner, offline state, and ObservationCard provenance list', () => {
    const powerDomainResp: DomainHealthResponse = {
      api_version: 'v1',
      mode: 'read_only',
      generated_at: '2026-12-09T17:10:00.000Z',
      assessment: {
        domain: 'power',
        severity: 'attention',
        evaluated_at: '2026-12-09T17:10:00.000Z',
        confidence: 'high',
        stale: true,
        data_quality_notes: ['Collector data exceeded freshness window'],
        findings: [],
        observation_count: 1,
        summary: 'power health is attention',
      },
    }

    __setMockQuery('fi-domain-health:power', { data: powerDomainResp })
    __setMockQuery('fi-domain-observations:power:100', {
      data: {
        api_version: 'v1',
        mode: 'read_only',
        generated_at: '2026-12-09T17:10:00.000Z',
        count: 1,
        items: [makeObs({ domain: 'power', feature: 'battery_charge', value: { percentage: 78 } })],
      },
    })

    const fakeCtx: PluginContext = {
      source: 'test',
      rest: async () => ({}),
      socket: () => () => {},
      onEvent: () => () => {},
      registerMany: () => {},
      onDispose: () => {},
    }

    const html = renderToStaticMarkup(
      <DomainsView
        ctx={fakeCtx}
        selectedDomain="power"
        systemHealth={undefined}
        overview={SAMPLE_OVERVIEW}
        capabilitiesFreshness={undefined}
        onSelectDomain={() => {}}
        onBackToOverview={() => {}}
      />
    )
    assert.match(html, /aria-label="Intelligence domains"/)
    assert.match(html, /Power Intelligence/)
    assert.match(html, /Power telemetry is stale/)
    assert.match(html, /Underlying Normalized Observations \(1\)/)
    assert.match(html, /test-fixture/)

    // Offline state renders daemon_offline alert banner
    __clearMockQueries()
    __setMockQuery('fi-domain-health:power', {
      error: new ApiClientError('daemon_offline', 'daemon offline', '/daemon/health/domains/power', 503),
      isError: true,
    })
    const offlineHtml = renderToStaticMarkup(
      <DomainsView
        ctx={fakeCtx}
        selectedDomain="power"
        systemHealth={undefined}
        overview={undefined}
        capabilitiesFreshness={undefined}
        onSelectDomain={() => {}}
        onBackToOverview={() => {}}
      />
    )
    assert.match(offlineHtml, /role="alert"/)
    assert.match(offlineHtml, /Fedora Intelligence daemon is unreachable/)
  })
})
