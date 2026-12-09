import { Badge, StatusDot } from '@hermes/plugin-sdk'
import {
  ApiClientError,
  type DomainHealthAssessment,
  type DomainName,
  type IncidentRecord,
  type NormalizedObservation,
} from '../api/types'
import { ActionButton } from './ActionButton'
import { AvailabilityBadge } from './AvailabilityBadge'
import { DetailDrawer } from './DetailDrawer'
import { formatAgeSeconds } from './FreshnessBadge'
import { MetricCard } from './MetricCard'
import { SeverityBadge } from './SeverityBadge'
import { StateBanner } from './StateBanner'
import {
  DOMAIN_META,
  asObj,
  deriveFreshnessPresentation,
  formatDurationMs,
  formatFeatureName,
  formatIntervalSeconds,
  formatTimestampShort,
  redactSensitiveEntries,
  sanitizeStructuredValue,
  summarizeObservationValue,
} from './formatters'

export interface ObservationDetailProps {
  observationId: string
  observation: NormalizedObservation | null
  domainAssessment?: DomainHealthAssessment | null
  relatedIncidents?: readonly IncidentRecord[]
  isLoading: boolean
  error: unknown
  onClose: () => void
  onOpenDomain: (domain: DomainName) => void
  onOpenIncident: (incidentId: string) => void
}

/**
 * Read-only normalized observation detail panel.
 * Reuses M1-D2 sensitive-key redaction, never converts null/permission-limited to 0,
 * and keeps sanitized raw JSON collapsed by default.
 */
export function ObservationDetail({
  observationId,
  observation,
  domainAssessment,
  relatedIncidents = [],
  isLoading,
  error,
  onClose,
  onOpenDomain,
  onOpenIncident,
}: ObservationDetailProps) {
  if (error instanceof ApiClientError && error.kind === 'not_found') {
    return (
      <DetailDrawer title="Observation Not Found" subtitle={observationId} onClose={onClose}>
        <StateBanner
          kind="empty"
          title="Observation record is unavailable"
          message={`Observation '${observationId}' was not found in fi-daemon storage (it may have been superseded or pruned).`}
        />
      </DetailDrawer>
    )
  }

  if (error && !observation) {
    const isOffline = error instanceof ApiClientError && error.kind === 'daemon_offline'
    return (
      <DetailDrawer title="Observation Unavailable" subtitle={observationId} onClose={onClose}>
        <StateBanner
          kind={isOffline ? 'daemon_offline' : 'error'}
          title={
            isOffline
              ? 'Fedora Intelligence daemon is unreachable'
              : 'Failed loading observation detail'
          }
          message={error instanceof Error ? error.message : String(error)}
        />
      </DetailDrawer>
    )
  }

  if (isLoading && !observation) {
    return (
      <DetailDrawer title="Loading observation..." subtitle={observationId} onClose={onClose}>
        <StateBanner
          kind="loading"
          title="Loading observation detail..."
          message="Fetching normalized observation record from fi-daemon."
        />
      </DetailDrawer>
    )
  }

  if (!observation) {
    return (
      <DetailDrawer title="Observation Not Found" subtitle={observationId} onClose={onClose}>
        <StateBanner
          kind="empty"
          title="No observation data available"
          message={`Unable to display observation '${observationId}'.`}
        />
      </DetailDrawer>
    )
  }

  const domainMeta = DOMAIN_META[observation.domain]
  const fresh = deriveFreshnessPresentation(observation.freshness)
  const objVal = asObj(observation.value)
  const redactedEntries = objVal ? redactSensitiveEntries(objVal) : []
  const sanitizedJson = JSON.stringify(sanitizeStructuredValue(observation.value), null, 2)

  return (
    <DetailDrawer
      title={formatFeatureName(observation.feature)}
      subtitle={`ID: ${observation.observation_id} · Feature: ${observation.feature}`}
      badges={
        <>
          <Badge variant="default">
            {domainMeta.glyph} {domainMeta.label}
          </Badge>
          <AvailabilityBadge
            availability={observation.availability}
            reason={observation.availability_reason}
          />
          <span
            title={fresh.detail}
            className="inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs text-(--ui-text-secondary)"
          >
            <StatusDot tone={fresh.tone} />
            <span>{fresh.label}</span>
          </span>
        </>
      }
      onClose={onClose}
    >
      {/* Human-Readable Value */}
      <div className="fi-card-inset flex flex-col gap-1.5 p-3">
        <span className="fi-section-title">Observed Value</span>
        <span className="fi-break text-sm font-medium text-(--fi-text-primary)">
          {summarizeObservationValue(observation)}
        </span>
        {observation.availability_reason ? (
          <p className="fi-break text-xs text-(--fi-text-secondary)">
            Availability note: {observation.availability_reason}
          </p>
        ) : null}
        {observation.availability === 'permission_limited' ? (
          <p className="text-xs text-(--fi-text-muted)">
            Permission-limited telemetry is unavailable under the unprivileged user daemon and is
            never interpreted as zero or negative.
          </p>
        ) : null}
      </div>

      {/* Key Metadata */}
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetricCard label="Type" value={observation.observation_type} mono />
        <MetricCard label="Unit" value={observation.unit ?? 'None'} mono />
        <MetricCard label="Confidence" value={observation.confidence} mono />
        <MetricCard label="Collector" value={observation.source_collector} mono />
      </div>

      {/* Structured Redacted Fields (when value is a record) */}
      {redactedEntries.length > 0 ? (
        <div className="flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3">
          <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Structured Attributes (Sensitive Keys Redacted)
          </span>
          <dl className="grid grid-cols-1 gap-1.5 text-xs sm:grid-cols-2">
            {redactedEntries.map(([key, val]) => (
              <div key={key} className="flex flex-col gap-0.5">
                <dt className="font-mono text-(--ui-text-tertiary)">{key}</dt>
                <dd className="text-(--ui-text-primary)">{val}</dd>
              </div>
            ))}
          </dl>
        </div>
      ) : null}

      {/* Freshness & Provenance */}
      <div className="grid grid-cols-1 gap-2 rounded-lg border border-(--ui-border) p-3 text-xs sm:grid-cols-2">
        <div className="flex flex-col gap-1">
          <span className="text-(--ui-text-tertiary)">Freshness & Timing</span>
          <span className="font-mono text-(--ui-text-secondary)">
            Collected: {formatTimestampShort(observation.collected_at)}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Source time: {formatTimestampShort(observation.source_timestamp)}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Age: {formatAgeSeconds(observation.freshness.age_seconds)} · Cadence:{' '}
            {formatIntervalSeconds(observation.freshness.interval_seconds)}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Duration: {formatDurationMs(observation.freshness.last_duration_ms)} · Failures:{' '}
            {observation.freshness.consecutive_failures}
          </span>
        </div>

        <div className="flex flex-col gap-1">
          <span className="text-(--ui-text-tertiary)">Provenance & Identity</span>
          <span className="font-mono text-(--ui-text-secondary)">
            Source: {observation.provenance}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Fingerprint: {observation.fingerprint}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Correlation: {observation.correlation_key ?? 'None'}
          </span>
          <div className="pt-1">
            <ActionButton
              intent="secondary"
              size="sm"
              onClick={() => onOpenDomain(observation.domain)}
            >
              Open {domainMeta.label} Domain
            </ActionButton>
          </div>
        </div>
      </div>

      {/* Domain Data-Quality Notes */}
      {domainAssessment && domainAssessment.data_quality_notes.length > 0 ? (
        <div className="flex flex-col gap-1 rounded-lg border border-(--ui-border) p-3 text-xs">
          <span className="font-medium text-(--ui-text-primary)">Domain Data-Quality Notes</span>
          <ul className="list-disc pl-4 text-(--ui-text-secondary)">
            {domainAssessment.data_quality_notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {/* Related Incidents */}
      {relatedIncidents.length > 0 ? (
        <div className="flex flex-col gap-1.5">
          <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Related Incidents ({relatedIncidents.length})
          </span>
          <div className="flex flex-col gap-1.5">
            {relatedIncidents.map((inc) => (
              <button
                key={inc.incident_id}
                type="button"
                onClick={() => onOpenIncident(inc.incident_id)}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-(--ui-border) p-2.5 text-left text-xs transition-colors hover:border-(--ui-text-primary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
              >
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={inc.severity} />
                  <span className="font-medium text-(--ui-text-primary)">{inc.title}</span>
                </div>
                <span className="font-mono text-(--ui-text-tertiary)">{inc.incident_id}</span>
              </button>
            ))}
          </div>
        </div>
      ) : null}

      {/* Collapsed-by-Default Sanitized Raw JSON */}
      <details className="rounded-lg border border-(--ui-border) p-3">
        <summary className="cursor-pointer text-xs font-medium text-(--ui-text-secondary) hover:text-(--ui-text-primary)">
          Sanitized Structured Value (JSON — Collapsed by Default)
        </summary>
        <pre className="mt-2 overflow-x-auto font-mono text-xs text-(--ui-text-secondary)">
          {sanitizedJson}
        </pre>
      </details>
    </DetailDrawer>
  )
}
