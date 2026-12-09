import type { ObservationFreshness } from '../api/types'
import { deriveFreshnessPresentation, formatIntervalSeconds } from './formatters'

export interface FreshnessScaleProps {
  freshness: ObservationFreshness | null
}

/**
 * Compact visual freshness scale showing collector age relative to expected cadence
 * (`interval_seconds`) and backend staleness threshold (`stale_after_seconds`).
 * Pure UI visualization — never mutates backend health or severity.
 */
export function FreshnessScale({ freshness }: FreshnessScaleProps) {
  const presentation = deriveFreshnessPresentation(freshness)

  if (!freshness || freshness.age_seconds === null || freshness.stale_after_seconds <= 0) {
    return (
      <div className="flex flex-col gap-1" aria-label={`Freshness scale: ${presentation.label}`}>
        <div
          className="h-1.5 w-full rounded-full"
          style={{
            background: 'var(--fi-surface-secondary)',
            border: '1px dashed var(--fi-border-default)',
          }}
        />
      </div>
    )
  }

  const ratio = Math.min(100, Math.max(4, (freshness.age_seconds / freshness.stale_after_seconds) * 100))
  const cadenceMark = Math.min(
    96,
    Math.max(4, (freshness.interval_seconds / freshness.stale_after_seconds) * 100)
  )
  const fillColor =
    presentation.state === 'stale'
      ? 'var(--fi-warning)'
      : presentation.state === 'aging'
        ? 'var(--fi-attention)'
        : 'var(--fi-healthy)'

  return (
    <div
      className="flex flex-col gap-1"
      title={presentation.detail}
      aria-label={`Freshness scale: ${presentation.label}`}
    >
      <div
        className="relative h-1.5 w-full overflow-hidden rounded-full"
        style={{
          background: 'var(--fi-surface-secondary)',
          border: '1px solid var(--fi-border-subtle)',
        }}
      >
        <div
          className="h-full rounded-full"
          style={{ width: `${ratio}%`, background: fillColor }}
        />
        <div
          aria-hidden="true"
          title={`Expected cadence: ${formatIntervalSeconds(freshness.interval_seconds)}`}
          className="absolute inset-y-0"
          style={{
            left: `${cadenceMark}%`,
            width: '1.5px',
            background: 'var(--fi-text-muted)',
            opacity: 0.7,
          }}
        />
      </div>
    </div>
  )
}
