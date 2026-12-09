import { Badge } from '@hermes/plugin-sdk'
import {
  ApiClientError,
  type DomainHealthAssessment,
  type DomainName,
  type IncidentRecord,
} from '../api/types'
import { ActionButton } from './ActionButton'
import { DetailDrawer } from './DetailDrawer'
import { formatIncidentStatusLabel } from './IncidentCard'
import { MetricCard } from './MetricCard'
import { SeverityBadge } from './SeverityBadge'
import { StateBanner } from './StateBanner'
import { DOMAIN_META, formatTimestampShort } from './formatters'

export interface IncidentDetailProps {
  incidentId: string
  incident: IncidentRecord | null
  domainAssessment?: DomainHealthAssessment | null
  isLoading: boolean
  error: unknown
  onClose: () => void
  onOpenDomain: (domain: DomainName) => void
  onOpenObservation: (observationId: string, domain: DomainName) => void
}

/**
 * Strictly read-only incident detail inspector.
 * Never renders acknowledge, resolve, dismiss, delete, or remediation controls.
 */
export function IncidentDetail({
  incidentId,
  incident,
  domainAssessment,
  isLoading,
  error,
  onClose,
  onOpenDomain,
  onOpenObservation,
}: IncidentDetailProps) {
  if (error instanceof ApiClientError && error.kind === 'not_found') {
    return (
      <DetailDrawer title="Incident Not Found" subtitle={incidentId} onClose={onClose}>
        <StateBanner
          kind="empty"
          title="Incident record is unavailable"
          message={`Incident '${incidentId}' was not found in fi-daemon storage (it may have been pruned or expired).`}
        />
      </DetailDrawer>
    )
  }

  if (error && !incident) {
    const isOffline = error instanceof ApiClientError && error.kind === 'daemon_offline'
    return (
      <DetailDrawer title="Incident Unavailable" subtitle={incidentId} onClose={onClose}>
        <StateBanner
          kind={isOffline ? 'daemon_offline' : 'error'}
          title={isOffline ? 'Fedora Intelligence daemon is unreachable' : 'Failed loading incident detail'}
          message={error instanceof Error ? error.message : String(error)}
        />
      </DetailDrawer>
    )
  }

  if (isLoading && !incident) {
    return (
      <DetailDrawer title="Loading incident..." subtitle={incidentId} onClose={onClose}>
        <StateBanner
          kind="loading"
          title="Loading incident record..."
          message="Fetching incident lifecycle state and provenance from fi-daemon."
        />
      </DetailDrawer>
    )
  }

  if (!incident) {
    return (
      <DetailDrawer title="Incident Not Found" subtitle={incidentId} onClose={onClose}>
        <StateBanner
          kind="empty"
          title="No incident data available"
          message={`Unable to display incident '${incidentId}'.`}
        />
      </DetailDrawer>
    )
  }

  const domainMeta = DOMAIN_META[incident.domain]

  return (
    <DetailDrawer
      title={incident.title}
      subtitle={`ID: ${incident.incident_id} · Rule: ${incident.rule_id}`}
      badges={
        <>
          <SeverityBadge severity={incident.severity} />
          <Badge variant="default">{formatIncidentStatusLabel(incident.status)}</Badge>
          <Badge variant="default">
            {domainMeta.glyph} {domainMeta.label}
          </Badge>
        </>
      }
      onClose={onClose}
    >
      <p className="text-xs text-(--ui-text-primary)">{incident.explanation}</p>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetricCard label="Lifecycle Status" value={formatIncidentStatusLabel(incident.status)} />
        <MetricCard label="Occurrences" value={`${incident.occurrence_count}x`} />
        <MetricCard label="Healthy Streak" value={String(incident.healthy_streak)} />
        <MetricCard label="Confidence" value={incident.confidence} mono />
      </div>

      <div className="fi-card-inset grid grid-cols-1 gap-3 p-3 text-xs sm:grid-cols-2">
        <div className="flex flex-col gap-1">
          <span className="fi-section-title">Lifecycle Timestamps</span>
          <span className="font-mono text-(--fi-text-secondary)">
            First seen: {formatTimestampShort(incident.first_seen_at)}
          </span>
          <span className="font-mono text-(--fi-text-secondary)">
            Last seen: {formatTimestampShort(incident.last_seen_at)}
          </span>
          <span className="font-mono text-(--fi-text-secondary)">
            Last evaluated: {formatTimestampShort(incident.last_evaluated_at)}
          </span>
          {incident.resolved_at ? (
            <span className="font-mono text-(--fi-text-secondary)">
              Resolved: {formatTimestampShort(incident.resolved_at)}
            </span>
          ) : null}
        </div>

        <div className="flex flex-col gap-1">
          <span className="fi-section-title">Correlation & Provenance</span>
          <span className="fi-break font-mono text-(--fi-text-secondary)">
            Fingerprint: {incident.fingerprint}
          </span>
          <span className="fi-break font-mono text-(--fi-text-secondary)">
            Correlation: {incident.correlation_key ?? 'None'}
          </span>
          <span className="fi-break font-mono text-(--fi-text-secondary)">
            Provenance: {incident.provenance}
          </span>
        </div>
      </div>

      {domainAssessment ? (
        <div className="flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="font-medium text-(--ui-text-primary)">
                {domainMeta.label} Domain Context
              </span>
              <SeverityBadge severity={domainAssessment.severity} />
            </div>
            <ActionButton intent="secondary" size="sm" onClick={() => onOpenDomain(incident.domain)}>
              Open {domainMeta.label} Domain
            </ActionButton>
          </div>
          <p className="text-(--ui-text-secondary)">{domainAssessment.summary}</p>
          {domainAssessment.data_quality_notes.length > 0 ? (
            <ul className="list-disc pl-4 text-(--ui-text-tertiary)">
              {domainAssessment.data_quality_notes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      <div className="flex flex-col gap-2">
        <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
          Linked Observations ({incident.observation_ids.length})
        </span>
        {incident.observation_ids.length === 0 ? (
          <span className="text-xs text-(--ui-text-tertiary)">
            No observation IDs linked to this incident record.
          </span>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {incident.observation_ids.map((obsId) => (
              <button
                key={obsId}
                type="button"
                onClick={() => onOpenObservation(obsId, incident.domain)}
                className="rounded-md border border-(--ui-border) px-2.5 py-1 font-mono text-xs text-(--ui-text-secondary) transition-colors hover:border-(--ui-text-primary) hover:text-(--ui-text-primary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
              >
                {obsId}
              </button>
            ))}
          </div>
        )}
      </div>

      <p className="text-xs text-(--ui-text-tertiary)">
        Read-only view: incident lifecycle transitions are managed solely by the deterministic
        M1-C3 IncidentEngine inside fi-daemon.
      </p>
    </DetailDrawer>
  )
}
