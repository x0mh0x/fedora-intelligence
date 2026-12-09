import { Badge } from '@hermes/plugin-sdk'
import type { IncidentRecord, IncidentStatus } from '../api/types'
import { SeverityBadge } from './SeverityBadge'
import { DOMAIN_META, formatTimestampShort } from './formatters'

export interface IncidentCardProps {
  incident: IncidentRecord
  selected: boolean
  onSelect: (incidentId: string) => void
}

export function formatIncidentStatusLabel(status: IncidentStatus): string {
  switch (status) {
    case 'active':
      return 'Active'
    case 'acknowledged':
      return 'Acknowledged'
    case 'resolved':
      return 'Resolved'
  }
}

export function IncidentCard({ incident, selected, onSelect }: IncidentCardProps) {
  const domainMeta = DOMAIN_META[incident.domain]

  return (
    <button
      type="button"
      aria-pressed={selected}
      onClick={() => onSelect(incident.incident_id)}
      className={`flex w-full flex-col gap-2 rounded-lg border p-3.5 text-left transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${
        selected
          ? 'border-(--ui-text-primary)'
          : 'border-(--ui-border) hover:border-(--ui-text-secondary)'
      }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={incident.severity} />
          <Badge variant="default">{formatIncidentStatusLabel(incident.status)}</Badge>
          <Badge variant="default">
            {domainMeta.glyph} {domainMeta.label}
          </Badge>
        </div>
        <span className="font-mono text-xs tabular-nums text-(--ui-text-tertiary)">
          Seen {incident.occurrence_count}x · {incident.observation_ids.length} obs
        </span>
      </div>

      <div className="text-xs font-semibold text-(--ui-text-primary)">{incident.title}</div>
      <p className="text-xs text-(--ui-text-secondary)">{incident.explanation}</p>

      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs text-(--ui-text-tertiary)">
        <span>
          First: {formatTimestampShort(incident.first_seen_at)} · Last:{' '}
          {formatTimestampShort(incident.last_seen_at)}
        </span>
        <span>
          {incident.correlation_key
            ? `corr=${incident.correlation_key}`
            : `fp=${incident.fingerprint.slice(0, 12)}`}
        </span>
      </div>
    </button>
  )
}
