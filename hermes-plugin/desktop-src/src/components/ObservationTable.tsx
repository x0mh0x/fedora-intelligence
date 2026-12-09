import { Badge, StatusDot } from '@hermes/plugin-sdk'
import type { NormalizedObservation } from '../api/types'
import { AvailabilityBadge } from './AvailabilityBadge'
import { formatAgeSeconds } from './FreshnessBadge'
import {
  DOMAIN_META,
  deriveFreshnessPresentation,
  formatFeatureName,
  formatTimestampShort,
  summarizeObservationValue,
} from './formatters'

export interface ObservationTableProps {
  observations: readonly NormalizedObservation[]
  selectedObservationId: string | null
  onSelect: (observationId: string) => void
}

export function ObservationTable({
  observations,
  selectedObservationId,
  onSelect,
}: ObservationTableProps) {
  return (
    <div className="flex flex-col gap-2" role="list" aria-label="Normalized observations">
      {observations.map((obs) => {
        const selected = obs.observation_id === selectedObservationId
        const domainMeta = DOMAIN_META[obs.domain]
        const fresh = deriveFreshnessPresentation(obs.freshness)
        const ageText =
          obs.freshness.age_seconds !== null ? formatAgeSeconds(obs.freshness.age_seconds) : null

        return (
          <button
            key={obs.observation_id}
            type="button"
            role="listitem"
            aria-pressed={selected}
            onClick={() => onSelect(obs.observation_id)}
            className={`flex w-full flex-col gap-1.5 rounded-lg border p-3 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${
              selected
                ? 'border-(--ui-text-primary)'
                : 'border-(--ui-border) hover:border-(--ui-text-secondary)'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-(--ui-text-primary)">
                  {formatFeatureName(obs.feature)}
                </span>
                <Badge variant="default">
                  {domainMeta.glyph} {domainMeta.label}
                </Badge>
                <span className="font-mono text-xs text-(--ui-text-tertiary)">{obs.feature}</span>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <AvailabilityBadge
                  availability={obs.availability}
                  reason={obs.availability_reason}
                />
                <span
                  title={fresh.detail}
                  className="inline-flex items-center gap-1.5 text-xs tabular-nums text-(--ui-text-secondary)"
                >
                  <StatusDot tone={fresh.tone} />
                  <span>{ageText ? `${fresh.label} · ${ageText}` : fresh.label}</span>
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-(--ui-text-primary)">
                {summarizeObservationValue(obs)}
                {obs.unit && typeof obs.value !== 'number' ? ` (${obs.unit})` : ''}
              </span>
              <span className="font-mono text-(--ui-text-tertiary)">
                confidence={obs.confidence}
              </span>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs text-(--ui-text-tertiary)">
              <span>
                collector={obs.source_collector} · {obs.provenance}
              </span>
              <span>{formatTimestampShort(obs.collected_at)}</span>
            </div>
          </button>
        )
      })}
    </div>
  )
}
