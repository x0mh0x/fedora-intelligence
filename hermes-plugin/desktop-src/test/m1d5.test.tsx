/**
 * M1-D5 visual design-system, theme-token, iconography, accessibility, and
 * component-refinement tests (Node built-in `node:test` + `react-dom/server`).
 */

import assert from 'node:assert/strict'
import { beforeEach, describe, it } from 'node:test'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  type PluginContext,
  __clearMockQueries,
  __setMockQuery,
} from './sdk-mock'

import {
  ALL_COLLECTOR_STATUSES,
  ALL_DOMAINS,
  ALL_FEATURE_AVAILABILITIES,
  ALL_SEVERITIES,
  type SystemHealthAssessment,
} from '../src/api/types'
import { AvailabilityBadge, getAvailabilityMeta } from '../src/components/AvailabilityBadge'
import { FreshnessScale } from '../src/components/FreshnessScale'
import { SeverityBadge, getSeverityMeta } from '../src/components/SeverityBadge'
import { StateBanner } from '../src/components/StateBanner'
import { SystemHealthMatrix } from '../src/components/SystemHealthMatrix'
import { StyleSheet } from '../src/design/StyleSheet'
import { DomainIcon, FedoraEmblemIcon, TabIcon, UiIcon } from '../src/design/icons'
import {
  DARK_THEME_TOKENS,
  FI_DESIGN_STYLESHEET,
  LAYOUT_TOKENS,
  LIGHT_THEME_TOKENS,
  SEVERITY_CSS_VARS,
} from '../src/design/tokens'
import { NAV_TABS, resetPluginState } from '../src/state/navigation'
import { IntelligenceShell } from '../src/views/IntelligenceShell'

const FAKE_CTX: PluginContext = {
  source: 'test-m1d5',
  rest: async () => ({}),
  socket: () => () => {},
  onEvent: () => () => {},
  registerMany: () => {},
  onDispose: () => {},
}

const SAMPLE_HEALTH: SystemHealthAssessment = {
  api_version: 'v1',
  mode: 'read_only',
  evaluated_at: '2026-12-09T18:10:00.000Z',
  overall_severity: 'warning',
  confidence: 'high',
  psi_thresholds_enabled: false,
  active_incident_count: 2,
  summary: 'System health is warning (power=attention, network=warning)',
  domains: {
    hardware: { domain: 'hardware', severity: 'healthy', evaluated_at: '2026-12-09T18:10:00Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 5, summary: 'Healthy' },
    power: { domain: 'power', severity: 'attention', evaluated_at: '2026-12-09T18:10:00Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 4, summary: 'Moderate battery wear' },
    storage: { domain: 'storage', severity: 'healthy', evaluated_at: '2026-12-09T18:10:00Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 8, summary: 'Healthy' },
    network: { domain: 'network', severity: 'warning', evaluated_at: '2026-12-09T18:10:00Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 20, summary: 'Listener warning' },
    security: { domain: 'security', severity: 'healthy', evaluated_at: '2026-12-09T18:10:00Z', confidence: 'high', stale: false, data_quality_notes: [], findings: [], observation_count: 4, summary: 'Enforcing' },
    services: { domain: 'services', severity: 'unknown', evaluated_at: '2026-12-09T18:10:00Z', confidence: 'low', stale: false, data_quality_notes: [], findings: [], observation_count: 0, summary: 'Awaiting data' },
  },
}

describe('M1-D5 design-system token completeness, light/dark parity, and host isolation', () => {
  it('defines complete paired Light and Dark theme tokens with intentional visual differentiation', () => {
    const lightKeys = Object.keys(LIGHT_THEME_TOKENS).sort()
    const darkKeys = Object.keys(DARK_THEME_TOKENS).sort()
    assert.deepEqual(lightKeys, darkKeys)
    assert.ok(lightKeys.length >= 40)

    for (const k of lightKeys) {
      const lv = LIGHT_THEME_TOKENS[k as keyof typeof LIGHT_THEME_TOKENS]
      const dv = DARK_THEME_TOKENS[k as keyof typeof DARK_THEME_TOKENS]
      assert.ok(typeof lv === 'string' && lv.length > 0, `Empty light token: ${k}`)
      assert.ok(typeof dv === 'string' && dv.length > 0, `Empty dark token: ${k}`)
    }

    // Accent, surfaces, and shadows differ intentionally between warm Light and graphite Dark
    assert.notEqual(LIGHT_THEME_TOKENS.accent, DARK_THEME_TOKENS.accent)
    assert.notEqual(LIGHT_THEME_TOKENS.bgCanvas, DARK_THEME_TOKENS.bgCanvas)
    assert.notEqual(LIGHT_THEME_TOKENS.shadowDrawer, DARK_THEME_TOKENS.shadowDrawer)

    // Layout scale tokens exist
    assert.equal(LAYOUT_TOKENS.controlMd, '32px')
    assert.equal(LAYOUT_TOKENS.radiusLg, '14px')
    assert.equal(LAYOUT_TOKENS.durationFast, '120ms')
  })

  it('scopes all stylesheet rules strictly to .fi-root with dark-mode & reduced-motion support and zero Hermes core selectors', () => {
    assert.match(FI_DESIGN_STYLESHEET, /\.fi-root\s*\{/)
    assert.match(FI_DESIGN_STYLESHEET, /:root\.dark \.fi-root/)
    assert.match(FI_DESIGN_STYLESHEET, /\.fi-root\[data-fi-color-scheme="dark"\]/)
    assert.match(FI_DESIGN_STYLESHEET, /@media \(prefers-reduced-motion: reduce\)/)
    assert.match(FI_DESIGN_STYLESHEET, /--fi-focus-ring/)

    // Never touch Hermes Desktop core markup or global body/root resets
    assert.doesNotMatch(FI_DESIGN_STYLESHEET, /\[data-(?:slot|tour|sidebar|testid|tree-|pane-host|titlebar-cluster)/)
    assert.doesNotMatch(FI_DESIGN_STYLESHEET, /(?:^|\n)\s*(?:body|html)\s*\{/)

    const styleHtml = renderToStaticMarkup(<StyleSheet />)
    assert.match(styleHtml, /data-fi-design-system="m1d5"/)
  })
})

describe('M1-D5 semantic severity, availability differentiation, and SVG iconography', () => {
  it('maps all 6 severities to distinct semantic CSS tokens and pill classes', () => {
    const classes = new Set<string>()
    for (const sev of ALL_SEVERITIES) {
      assert.ok(SEVERITY_CSS_VARS[sev].color.startsWith('var(--fi-'))
      const meta = getSeverityMeta(sev)
      classes.add(meta.pillClass)
      const html = renderToStaticMarkup(<SeverityBadge severity={sev} />)
      assert.match(html, new RegExp(`data-fi-severity="${sev}"`))
      assert.match(html, new RegExp(meta.pillClass))
    }
    assert.equal(classes.size, ALL_SEVERITIES.length)
  })

  it('visually distinguishes permission_limited, not_detected, and unknown from failure states', () => {
    const allAvail = [...ALL_FEATURE_AVAILABILITIES, ...ALL_COLLECTOR_STATUSES]
    for (const state of allAvail) {
      const meta = getAvailabilityMeta(state)
      const html = renderToStaticMarkup(<AvailabilityBadge availability={state} />)
      assert.match(html, new RegExp(`data-fi-availability="${state}"`))
      assert.match(html, new RegExp(meta.label))
    }

    const permHtml = renderToStaticMarkup(<AvailabilityBadge availability="permission_limited" />)
    const unavailHtml = renderToStaticMarkup(<AvailabilityBadge availability="unavailable" />)
    assert.match(permHtml, /fi-pill-dashed/)
    assert.doesNotMatch(permHtml, /fi-pill-critical/)
    assert.match(unavailHtml, /fi-pill-critical/)

    const bannerHtml = renderToStaticMarkup(
      <StateBanner kind="permission_limited" title="Restricted" message="Unprivileged daemon" />
    )
    assert.match(bannerHtml, /fi-banner-permission_limited/)
    assert.match(bannerHtml, /<svg/)
  })

  it('renders crisp accessible inline SVG icons for emblem, all 6 domains, and all 5 tabs', () => {
    assert.match(renderToStaticMarkup(<FedoraEmblemIcon />), /<svg[^>]*aria-hidden="true"/)
    for (const d of ALL_DOMAINS) {
      assert.match(renderToStaticMarkup(<DomainIcon domain={d} />), /<svg[^>]*aria-hidden="true"/)
    }
    for (const t of NAV_TABS) {
      assert.match(renderToStaticMarkup(<TabIcon tab={t.id} />), /<svg[^>]*aria-hidden="true"/)
    }
    assert.match(renderToStaticMarkup(<UiIcon name="lock" />), /<svg[^>]*aria-hidden="true"/)
  })
})

describe('M1-D5 SystemHealthMatrix, FreshnessScale, and Shell visual integration', () => {
  beforeEach(() => {
    resetPluginState()
    __clearMockQueries()
  })

  it('renders SystemHealthMatrix across all 6 real domains without fabricating a numeric score', () => {
    const html = renderToStaticMarkup(
      <SystemHealthMatrix systemHealth={SAMPLE_HEALTH} onSelectDomain={() => {}} />
    )
    assert.match(html, /Six domain health segments/)
    assert.match(html, /3 Healthy/)
    assert.match(html, /1 Attention/)
    assert.match(html, /1 Warning/)
    assert.match(html, /1 Unknown/)
    assert.doesNotMatch(html, /\/\s*100|Health Score/i)
  })

  it('renders FreshnessScale accurately for fresh, stale, and missing freshness metadata', () => {
    const freshHtml = renderToStaticMarkup(
      <FreshnessScale
        freshness={{
          collected_at: '2026-12-09T18:10:00Z',
          last_success_at: '2026-12-09T18:10:00Z',
          age_seconds: 10,
          stale: false,
          stale_after_seconds: 90,
          interval_seconds: 30,
          consecutive_failures: 0,
          last_duration_ms: 8.1,
          last_error: null,
        }}
      />
    )
    assert.match(freshHtml, /Freshness scale: Fresh/)
    assert.match(freshHtml, /var\(--fi-healthy\)/)

    const missingHtml = renderToStaticMarkup(<FreshnessScale freshness={null} />)
    assert.match(missingHtml, /Freshness scale: Unknown/)
    assert.match(missingHtml, /dashed/)
  })

  it('mounts .fi-root, scoped StyleSheet, Adwaita segmented .fi-tabbar, and responsive shell classes', () => {
    __setMockQuery('fi-system-health', { data: SAMPLE_HEALTH })
    const html = renderToStaticMarkup(<IntelligenceShell ctx={FAKE_CTX} />)
    assert.match(html, /class="fi-root"/)
    assert.match(html, /data-fi-design-system="m1d5"/)
    assert.match(html, /class="fi-tabbar"/)
    assert.match(html, /class="fi-emblem"/)
    assert.match(html, /Six domain health segments/)
  })
})
