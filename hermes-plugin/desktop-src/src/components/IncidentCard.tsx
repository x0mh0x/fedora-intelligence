import { Badge } from '@hermes/plugin-sdk'
import type { IncidentRecord, IncidentStatus } from '../api/types'
import { DomainIcon } from '../design/icons'
import { SEVERITY_CSS_VARS } from '../design/tokens'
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
  const sevVars = SEVERITY_CSS_VARS[incident.severity]

  return (
    <button
      type="button"
      aria-pressed={selected}
      onClick={() => onSelect(incident.incident_id)}
      className="fi-row-item"
      style={{
        borderLeftColor: selected ? 'var(--fi-accent)' : sevVars.color,
      }}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={incident.severity} />
          <Badge variant="default">{formatIncidentStatusLabel(incident.status)}</Badge>
          <span className="fi-pill">
            <DomainIcon domain={incident.domain} size={11} />
            <span>{domainMeta.label}</span>
          </span>
        </div>
        <span className="font-mono text-[11px] tabular-nums text-(--fi-text-muted)">
          Seen {incident.occurrence_count}x · {incident.observation_ids.length} obs
        </span>
      </div>

      <div className="fi-break text-xs font-semibold text-(--fi-text-primary)">
        {incident.title}
      </div>
      <p className="fi-break text-xs leading-relaxed text-(--fi-text-secondary)">
        {incident.explanation}
      </p>

      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-(--fi-text-muted)">
        <span>
          First: {formatTimestampShort(incident.first_seen_at)} · Last:{' '}
          {formatTimestampShort(incident.last_seen_at)}
        </span>
        <span className="fi-break">
          {incident.correlation_key
            ? `corr=${incident.correlation_key}`
            : `fp=${incident.fingerprint.slice(0, 12)}`}
        </span>
      </div>
    </button>
  )
}
