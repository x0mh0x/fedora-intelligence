import { StatusDot, type PluginContext } from '@hermes/plugin-sdk'
import {
  useDomainHealthQuery,
  useDomainObservationsQuery,
  useJournalProbeQuery,
} from '../api/queries'
import {
  ALL_DOMAINS,
  ApiClientError,
  type CapabilitiesFreshnessResponse,
  type DomainName,
  type OverviewResponse,
  type SystemHealthAssessment,
} from '../api/types'
import { DomainHeader } from '../components/DomainHeader'
import { ObservationCard } from '../components/ObservationCard'
import { getSeverityMeta } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { DOMAIN_META } from '../components/formatters'
import { HardwareView } from './domains/HardwareView'
import { NetworkView } from './domains/NetworkView'
import { PowerView } from './domains/PowerView'
import { SecurityView } from './domains/SecurityView'
import { ServicesView } from './domains/ServicesView'
import { StorageView } from './domains/StorageView'

export interface DomainsViewProps {
  ctx: PluginContext
  selectedDomain: DomainName
  systemHealth: SystemHealthAssessment | undefined
  overview: OverviewResponse | undefined
  capabilitiesFreshness: CapabilitiesFreshnessResponse | undefined
  onSelectDomain: (domain: DomainName) => void
  onBackToOverview: () => void
}

function renderDomainError(error: unknown, onRetry: () => void) {
  if (error instanceof ApiClientError && error.kind === 'daemon_offline') {
    return (
      <StateBanner
        kind="daemon_offline"
        title="Fedora Intelligence daemon is unreachable"
        message="Unable to fetch live domain telemetry from fi-daemon.service."
        actionLabel="Retry"
        onAction={onRetry}
      />
    )
  }
  return (
    <StateBanner
      kind="error"
      title="Failed loading domain telemetry"
      message={error instanceof Error ? error.message : String(error)}
      actionLabel="Retry"
      onAction={onRetry}
    />
  )
}

export function DomainsView({
  ctx,
  selectedDomain,
  systemHealth,
  overview,
  capabilitiesFreshness,
  onSelectDomain,
  onBackToOverview,
}: DomainsViewProps) {
  // Poll ONLY the currently selected domain using its backend-aligned cadence tier.
  const domainHealthQuery = useDomainHealthQuery(ctx, selectedDomain, true)
  const domainObsQuery = useDomainObservationsQuery(ctx, selectedDomain, 100, true)
  const journalProbeQuery = useJournalProbeQuery(ctx, selectedDomain === 'security')

  const assessment = domainHealthQuery.data?.assessment ?? systemHealth?.domains[selectedDomain]
  const observations = domainObsQuery.data?.items ?? []
  const collectorInfo = capabilitiesFreshness?.collectors.find((c) => c.collector === selectedDomain)

  const error = domainHealthQuery.error ?? domainObsQuery.error ?? null
  const isInitialLoading =
    domainHealthQuery.isPending && domainObsQuery.isPending && !assessment && observations.length === 0

  const handleRetry = () => {
    void domainHealthQuery.refetch()
    void domainObsQuery.refetch()
    if (selectedDomain === 'security') {
      void journalProbeQuery.refetch()
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Compact 6-Domain Sub-Navigation */}
      <nav aria-label="Select intelligence domain">
        <div role="tablist" aria-label="Intelligence domains" className="flex flex-wrap items-center gap-1.5">
          {ALL_DOMAINS.map((dom) => {
            const meta = DOMAIN_META[dom]
            const active = selectedDomain === dom
            const domSeverity = systemHealth?.domains[dom]?.severity ?? 'unknown'
            const sevMeta = getSeverityMeta(domSeverity)
            return (
              <button
                key={dom}
                type="button"
                role="tab"
                id={`fi-domain-tab-${dom}`}
                aria-selected={active}
                aria-controls={`fi-domain-panel-${dom}`}
                onClick={() => onSelectDomain(dom)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${
                  active
                    ? 'border-(--ui-text-primary) text-(--ui-text-primary)'
                    : 'border-(--ui-border) text-(--ui-text-secondary) hover:text-(--ui-text-primary)'
                }`}
              >
                <StatusDot tone={sevMeta.tone} />
                <span>{meta.label}</span>
              </button>
            )
          })}
        </div>
      </nav>

      <div
        role="tabpanel"
        id={`fi-domain-panel-${selectedDomain}`}
        aria-labelledby={`fi-domain-tab-${selectedDomain}`}
        className="flex flex-col gap-4"
      >
        {error ? renderDomainError(error, handleRetry) : null}

        {isInitialLoading ? (
          <StateBanner
            kind="loading"
            title={`Loading ${DOMAIN_META[selectedDomain].label} intelligence...`}
            message="Fetching cached domain health assessment and normalized observations."
          />
        ) : (
          <>
            <DomainHeader
              domain={selectedDomain}
              assessment={assessment}
              collectorInfo={collectorInfo}
              onBackToOverview={onBackToOverview}
            />

            {assessment?.stale || collectorInfo?.freshness?.stale ? (
              <StateBanner
                kind="stale"
                title={`${DOMAIN_META[selectedDomain].label} telemetry is stale`}
                message="Last successful collection exceeded the configured freshness window."
              />
            ) : null}

            {selectedDomain === 'hardware' ? (
              <HardwareView observations={observations} hostMetrics={overview?.host_metrics ?? null} />
            ) : selectedDomain === 'power' ? (
              <PowerView observations={observations} />
            ) : selectedDomain === 'storage' ? (
              <StorageView observations={observations} />
            ) : selectedDomain === 'network' ? (
              <NetworkView observations={observations} />
            ) : selectedDomain === 'security' ? (
              <SecurityView
                observations={observations}
                journalProbe={journalProbeQuery.data}
                onOpenNetwork={() => onSelectDomain('network')}
              />
            ) : (
              <ServicesView
                observations={observations}
                systemdProbe={overview?.systemd_probe ?? null}
              />
            )}

            {/* Progressive-disclosure observation provenance list (no raw JSON) */}
            {observations.length > 0 ? (
              <details className="rounded-lg border border-(--ui-border) p-3.5">
                <summary className="cursor-pointer text-xs font-medium text-(--ui-text-secondary) hover:text-(--ui-text-primary)">
                  Underlying Normalized Observations ({observations.length})
                </summary>
                <div className="mt-3 flex flex-col gap-2">
                  {observations.map((obs) => (
                    <ObservationCard key={obs.observation_id} observation={obs} />
                  ))}
                </div>
              </details>
            ) : null}
          </>
        )}
      </div>
    </div>
  )
}
