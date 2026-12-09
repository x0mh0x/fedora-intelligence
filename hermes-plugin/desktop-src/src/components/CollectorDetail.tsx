import { Badge, StatusDot } from '@hermes/plugin-sdk'
import type { CapabilityFreshnessItem, DomainName, NormalizedObservation } from '../api/types'
import { ActionButton } from './ActionButton'
import { AvailabilityBadge } from './AvailabilityBadge'
import { DetailDrawer } from './DetailDrawer'
import { formatAgeSeconds } from './FreshnessBadge'
import { FreshnessScale } from './FreshnessScale'
import { MetricCard } from './MetricCard'
import {
  DOMAIN_META,
  collectorToDomain,
  deriveFreshnessPresentation,
  formatCollectorLabel,
  formatDurationMs,
  formatFeatureName,
  formatIntervalSeconds,
  formatTimestampShort,
  sanitizeErrorMessage,
  summarizeObservationValue,
} from './formatters'

export interface CollectorDetailProps {
  item: CapabilityFreshnessItem
  associatedObservations: readonly NormalizedObservation[]
  onClose: () => void
  onOpenDomain: (domain: DomainName) => void
  onOpenObservation: (observationId: string, domain: DomainName) => void
}

/**
 * Read-only collector & freshness detail panel.
 * Contains zero trigger, restart, reconfigure, or collector-execution controls.
 */
export function CollectorDetail({
  item,
  associatedObservations,
  onClose,
  onOpenDomain,
  onOpenObservation,
}: CollectorDetailProps) {
  const { collector, capability, freshness } = item
  const domain = collectorToDomain(collector)
  const fresh = deriveFreshnessPresentation(freshness)
  const sanitizedError = sanitizeErrorMessage(freshness?.last_error)

  return (
    <DetailDrawer
      title={formatCollectorLabel(collector)}
      subtitle={`Capability ID: ${collector}`}
      badges={
        <>
          <Badge variant="default">
            {domain ? `${DOMAIN_META[domain].glyph} ${DOMAIN_META[domain].label}` : 'Host Probe'}
          </Badge>
          <AvailabilityBadge availability={capability.status} reason={capability.reason} />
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
      {/* Capability vs Freshness Separation Metrics */}
      <FreshnessScale freshness={freshness} />
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <MetricCard label="Capability Status" value={capability.status} mono />
        <MetricCard
          label="Freshness State"
          value={fresh.label}
          subtext={fresh.uiDerived ? 'Derived from cadence (UI)' : 'Backend status'}
        />
        <MetricCard
          label="Collection Cadence"
          value={formatIntervalSeconds(freshness?.interval_seconds)}
        />
        <MetricCard
          label="Last Duration"
          value={formatDurationMs(freshness?.last_duration_ms)}
        />
      </div>

      {/* Timing & Failure Telemetry */}
      <div className="grid grid-cols-1 gap-2 rounded-lg border border-(--ui-border) p-3 text-xs sm:grid-cols-2">
        <div className="flex flex-col gap-1">
          <span className="text-(--ui-text-tertiary)">Freshness & Timestamps</span>
          <span className="font-mono text-(--ui-text-secondary)">
            Last success: {formatTimestampShort(freshness?.last_success_at)}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Last attempt: {formatTimestampShort(freshness?.collected_at ?? capability.last_checked_at)}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Age: {formatAgeSeconds(freshness?.age_seconds)} · Stale after:{' '}
            {formatIntervalSeconds(freshness?.stale_after_seconds)}
          </span>
        </div>

        <div className="flex flex-col gap-1">
          <span className="text-(--ui-text-tertiary)">Reliability & Boundaries</span>
          <span className="font-mono text-(--ui-text-secondary)">
            Consecutive failures: {freshness ? freshness.consecutive_failures : 'Unavailable'}
          </span>
          <span className="font-mono text-(--ui-text-secondary)">
            Capability checked: {formatTimestampShort(capability.last_checked_at)}
          </span>
          {capability.reason ? (
            <span className="text-(--ui-text-secondary)">Note: {capability.reason}</span>
          ) : null}
          {domain ? (
            <div className="pt-1">
              <ActionButton intent="secondary" size="sm" onClick={() => onOpenDomain(domain)}>
                Open {DOMAIN_META[domain].label} Domain
              </ActionButton>
            </div>
          ) : null}
        </div>
      </div>

      {sanitizedError ? (
        <div className="flex flex-col gap-1 rounded-lg border border-(--ui-border) p-3 text-xs">
          <span className="font-medium text-(--ui-text-primary)">Last Reported Error</span>
          <span className="font-mono text-(--ui-text-secondary)">{sanitizedError}</span>
        </div>
      ) : null}

      {/* Available vs Unavailable/Limited Features */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3 text-xs">
          <span className="font-medium text-(--ui-text-primary)">
            Available Features ({capability.available_features.length})
          </span>
          {capability.available_features.length === 0 ? (
            <span className="text-(--ui-text-tertiary)">None reported.</span>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {capability.available_features.map((f) => (
                <Badge key={f} variant="default">
                  {f}
                </Badge>
              ))}
            </div>
          )}
        </div>

        <div className="flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3 text-xs">
          <span className="font-medium text-(--ui-text-primary)">
            Unavailable / Permission-Limited ({capability.unavailable_features.length})
          </span>
          {capability.unavailable_features.length === 0 ? (
            <span className="text-(--ui-text-tertiary)">No feature limitations reported.</span>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {capability.unavailable_features.map((f) => (
                <Badge key={f} variant="default">
                  {f}
                </Badge>
              ))}
            </div>
          )}
          {capability.missing_permissions.length > 0 ? (
            <span className="font-mono text-(--ui-text-tertiary)">
              Missing permissions: {capability.missing_permissions.join(', ')}
            </span>
          ) : null}
        </div>
      </div>

      {/* Associated Observations */}
      {associatedObservations.length > 0 ? (
        <div className="flex flex-col gap-1.5">
          <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Associated Observations ({associatedObservations.length})
          </span>
          <div className="flex flex-col gap-1.5">
            {associatedObservations.slice(0, 8).map((obs) => (
              <button
                key={obs.observation_id}
                type="button"
                onClick={() => onOpenObservation(obs.observation_id, obs.domain)}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-(--ui-border) p-2.5 text-left text-xs transition-colors hover:border-(--ui-text-primary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
              >
                <span className="font-medium text-(--ui-text-primary)">
                  {formatFeatureName(obs.feature)}
                </span>
                <span className="text-(--ui-text-secondary)">
                  {summarizeObservationValue(obs)}
                </span>
              </button>
            ))}
          </div>
        </div>
      ) : null}

      <p className="text-xs text-(--ui-text-tertiary)">
        Read-only collector inspection: scheduling is controlled exclusively by fi-daemon. Direct
        collector execution, restarts, and reconfiguration are disabled.
      </p>
    </DetailDrawer>
  )
}
