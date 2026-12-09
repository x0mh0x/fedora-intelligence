import { Badge, StatusDot } from '@hermes/plugin-sdk'
import type { CapabilityFreshnessItem } from '../api/types'
import { AvailabilityBadge } from './AvailabilityBadge'
import { formatAgeSeconds } from './FreshnessBadge'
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
 * Renders a single collector card with strictly separated capability availability
 * and observation freshness indicators. Never equates permission-limited features
 * with collector failure.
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
      className={`flex w-full flex-col gap-2.5 rounded-lg border p-3.5 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${
        selected
          ? 'border-(--ui-text-primary)'
          : 'border-(--ui-border) hover:border-(--ui-text-secondary)'
      }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-col gap-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-semibold text-(--ui-text-primary)">
              {formatCollectorLabel(collector)}
            </span>
            <Badge variant="default">
              {domain ? `${DOMAIN_META[domain].glyph} ${DOMAIN_META[domain].label}` : 'Host Probe'}
            </Badge>
          </div>
          <span className="font-mono text-xs text-(--ui-text-tertiary)">{collector}</span>
        </div>

        {/* Capability Availability & Freshness explicitly rendered as TWO independent indicators */}
        <div className="flex flex-wrap items-center gap-2">
          <AvailabilityBadge availability={capability.status} reason={capability.reason} />
          <span
            title={fresh.detail}
            aria-label={`Freshness: ${fresh.label}`}
            className="inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs tabular-nums text-(--ui-text-secondary)"
          >
            <StatusDot tone={fresh.tone} />
            <span>{ageText ? `${fresh.label} · ${ageText}` : fresh.label}</span>
          </span>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2 text-xs text-(--ui-text-secondary) sm:grid-cols-4">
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

      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs text-(--ui-text-tertiary)">
        <span>Last success: {formatTimestampShort(freshness?.last_success_at)}</span>
        <span>Last check: {formatTimestampShort(freshness?.collected_at ?? capability.last_checked_at)}</span>
      </div>

      {sanitizedError ? (
        <div className="rounded-md border border-(--ui-border) px-2.5 py-1.5 font-mono text-xs text-(--ui-text-secondary)">
          Last error: {sanitizedError}
        </div>
      ) : null}
    </button>
  )
}
