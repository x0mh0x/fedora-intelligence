import type { NormalizedObservation } from '../api/types'
import { AvailabilityBadge } from './AvailabilityBadge'
import { FreshnessBadge } from './FreshnessBadge'
import { formatFeatureName, summarizeObservationValue } from './formatters'

export interface ObservationCardProps {
  observation: NormalizedObservation
}

export function ObservationCard({ observation }: ObservationCardProps) {
  return (
    <div className="flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium text-(--ui-text-primary)">
          {formatFeatureName(observation.feature)}
        </span>
        <div className="flex flex-wrap items-center gap-2">
          <AvailabilityBadge
            availability={observation.availability}
            reason={observation.availability_reason}
          />
          <FreshnessBadge
            stale={observation.freshness.stale}
            ageSeconds={observation.freshness.age_seconds}
            timestamp={observation.collected_at}
          />
        </div>
      </div>
      <div className="text-xs text-(--ui-text-secondary)">
        {summarizeObservationValue(observation)}
      </div>
      {observation.availability_reason ? (
        <div className="text-xs text-(--ui-text-tertiary)">
          Note: {observation.availability_reason}
        </div>
      ) : null}
      <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-(--ui-text-tertiary)">
        <span>{observation.provenance}</span>
        <span>·</span>
        <span>confidence={observation.confidence}</span>
        <span>·</span>
        <span>collector={observation.source_collector}</span>
      </div>
    </div>
  )
}
