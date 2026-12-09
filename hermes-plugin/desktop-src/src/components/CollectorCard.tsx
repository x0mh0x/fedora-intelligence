import { StatusDot } from '@hermes/plugin-sdk'
import type { CapabilityFreshnessItem } from '../api/types'
import { DomainIcon, UiIcon } from '../design/icons'
import { AvailabilityBadge } from './AvailabilityBadge'
import { formatAgeSeconds } from './FreshnessBadge'
import { FreshnessScale } from './FreshnessScale'
import {
  DOMAIN_META,
  collectorToDomain,
  deriveFreshnessPresentation,
  formatCollectorLabel,
  formatDurationMs,
  formatIntervalSeconds,
  formatTimestampShort,
  sanitizeErrorMessage,
} from './formatters'

export interface CollectorCardProps {
  item: CapabilityFreshnessItem
  selected: boolean
  onSelect: (collectorName: string) => void
}

/**
 * Collector inventory card with strictly separated capability availability,
 * freshness state badge, and visual FreshnessScale bar.
 */
export function CollectorCard({ item, selected, onSelect }: CollectorCardProps) {
  const { collector, capability, freshness } = item
  const domain = collectorToDomain(collector)
  const fresh = deriveFreshnessPresentation(freshness)
  const sanitizedError = sanitizeErrorMessage(freshness?.last_error)
  const ageText =
    freshness?.age_seconds !== null && freshness?.age_seconds !== undefined
      ? formatAgeSeconds(freshness.age_seconds)
      : null

  return (
    <button
      type="button"
      aria-pressed={selected}
      onClick={() => onSelect(collector)}
      className="fi-card-interactive flex w-full flex-col gap-3 p-4 text-left"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex items-start gap-2.5">
          <span className="fi-icon-badge">
            {domain ? <DomainIcon domain={domain} size={15} /> : <UiIcon name="activity" size={15} />}
          </span>
          <div className="flex flex-col gap-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-(--fi-text-primary)">
                {formatCollectorLabel(collector)}
              </span>
              <span className="fi-pill">
                {domain ? DOMAIN_META[domain].label : 'Host Probe'}
              </span>
            </div>
            <span className="font-mono text-[11px] text-(--fi-text-muted)">{collector}</span>
          </div>
        </div>

        {/* Capability Availability & Freshness explicitly rendered as TWO independent indicators */}
        <div className="flex flex-wrap items-center gap-2">
          <AvailabilityBadge availability={capability.status} reason={capability.reason} />
          <span
            title={fresh.detail}
            aria-label={`Freshness: ${fresh.label}`}
            className="fi-pill tabular-nums"
          >
            <StatusDot tone={fresh.tone} />
            <span>{ageText ? `${fresh.label} · ${ageText}` : fresh.label}</span>
          </span>
        </div>
      </div>

      <FreshnessScale freshness={freshness} />

      <div className="grid grid-cols-2 gap-2 text-xs text-(--fi-text-secondary) sm:grid-cols-4">
        <span>Cadence: {formatIntervalSeconds(freshness?.interval_seconds)}</span>
        <span>Duration: {formatDurationMs(freshness?.last_duration_ms)}</span>
        <span className="tabular-nums">
          Failures: {freshness ? freshness.consecutive_failures : 'Unavailable'}
        </span>
        <span className="tabular-nums">
          Features: {capability.available_features.length} avail
          {capability.unavailable_features.length > 0
            ? ` · ${capability.unavailable_features.length} limited`
            : ''}
        </span>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-(--fi-text-muted)">
        <span>Last success: {formatTimestampShort(freshness?.last_success_at)}</span>
        <span>
          Last check: {formatTimestampShort(freshness?.collected_at ?? capability.last_checked_at)}
        </span>
      </div>

      {sanitizedError ? (
        <div
          className="fi-break rounded-md px-2.5 py-1.5 font-mono text-[11px]"
          style={{
            background: 'var(--fi-critical-soft)',
            border: '1px solid var(--fi-critical-border)',
            color: 'var(--fi-critical-text)',
          }}
        >
          Last error: {sanitizedError}
        </div>
      ) : null}
    </button>
  )
}
