import { Badge, Button, Separator, host, useValue, type PluginContext } from '@hermes/plugin-sdk'
import {
  useActiveIncidentsQuery,
  useCapabilitiesFreshnessQuery,
  useOverviewQuery,
  usePingQuery,
  useSystemHealthQuery,
} from '../api/queries'
import { FreshnessBadge } from '../components/FreshnessBadge'
import { SeverityBadge } from '../components/SeverityBadge'
import {
  $activeTab,
  $liveState,
  $observationDomainFilter,
  $selectedCollector,
  $selectedDomain,
  $selectedIncidentId,
  $selectedObservationId,
  NAV_TABS,
  openDomain,
  openIncidentDetail,
  openObservationDetail,
  setActiveTab,
} from '../state/navigation'
import { CollectorsView } from './CollectorsView'
import { DomainsView } from './DomainsView'
import { IncidentsView } from './IncidentsView'
import { ObservationsView } from './ObservationsView'
import { OverviewView } from './OverviewView'

export interface IntelligenceShellProps {
  ctx: PluginContext
}

export function IntelligenceShell({ ctx }: IntelligenceShellProps) {
  const activeTab = useValue($activeTab)
  const selectedDomain = useValue($selectedDomain)
  const selectedIncidentId = useValue($selectedIncidentId)
  const selectedObservationId = useValue($selectedObservationId)
  const selectedCollector = useValue($selectedCollector)
  const observationDomainFilter = useValue($observationDomainFilter)
  const liveEvents = useValue($liveState)
  const gatewayState = useValue(host.state.gateway)

  const isOverview = activeTab === 'overview'
  const isDomains = activeTab === 'domains'
  const isIncidents = activeTab === 'incidents'
  const isObservations = activeTab === 'observations'
  const isCollectors = activeTab === 'collectors'

  // Deduplicated shared React Query hooks — only active views poll.
  const systemHealthQuery = useSystemHealthQuery(ctx, true)
  const overviewQuery = useOverviewQuery(ctx, isOverview || isDomains)
  const capFreshQuery = useCapabilitiesFreshnessQuery(ctx, isOverview || isDomains || isCollectors)
  const incidentsQuery = useActiveIncidentsQuery(ctx, 50, isOverview || isIncidents)
  const pingQuery = usePingQuery(ctx, !isOverview && !isDomains)

  const isFetching =
    systemHealthQuery.isFetching ||
    overviewQuery.isFetching ||
    capFreshQuery.isFetching ||
    incidentsQuery.isFetching ||
    pingQuery.isFetching

  const primaryError =
    systemHealthQuery.error ??
    overviewQuery.error ??
    capFreshQuery.error ??
    incidentsQuery.error ??
    null

  const handleRefresh = () => {
    void systemHealthQuery.refetch()
    if (isOverview || isDomains) {
      void overviewQuery.refetch()
    }
    if (isOverview || isDomains || isCollectors) {
      void capFreshQuery.refetch()
    }
    if (isOverview || isIncidents) {
      void incidentsQuery.refetch()
    }
    if (!isOverview && !isDomains) {
      void pingQuery.refetch()
    }
  }

  const activeIncidentCount =
    systemHealthQuery.data?.active_incident_count ?? incidentsQuery.data?.count ?? 0

  return (
    <div className="mx-auto flex h-full w-full max-w-5xl flex-col gap-4 p-6 text-sm">
      {/* Header */}
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-base font-semibold text-(--ui-text-primary)">
              Fedora Intelligence
            </h1>
            <Badge variant="default">Read-Only</Badge>
            {systemHealthQuery.data ? (
              <SeverityBadge severity={systemHealthQuery.data.overall_severity} />
            ) : null}
          </div>
          <p className="text-xs text-(--ui-text-tertiary)">
            {overviewQuery.data?.host_metrics?.os_pretty_name
              ? `${overviewQuery.data.host_metrics.os_pretty_name} · Native Hermes Desktop Intelligence`
              : 'Native Fedora Workstation intelligence layer inside Hermes Desktop'}
          </p>
        </div>

        <div className="flex items-center gap-3">
          {systemHealthQuery.data ? (
            <FreshnessBadge stale={false} timestamp={systemHealthQuery.data.evaluated_at} />
          ) : null}
          <Button variant="default" disabled={isFetching} onClick={handleRefresh}>
            {isFetching ? 'Refreshing...' : 'Refresh'}
          </Button>
        </div>
      </header>

      {/* Compact Secondary Navigation (5 tabs inside single Hermes sidebar route) */}
      <nav aria-label="Fedora Intelligence sections">
        <div
          role="tablist"
          aria-label="Fedora Intelligence views"
          className="flex flex-wrap items-center gap-1.5"
        >
          {NAV_TABS.map((tab) => {
            const selected = activeTab === tab.id
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                id={`fi-tab-${tab.id}`}
                aria-selected={selected}
                aria-controls={`fi-panel-${tab.id}`}
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${
                  selected
                    ? 'border-(--ui-text-primary) text-(--ui-text-primary)'
                    : 'border-(--ui-border) text-(--ui-text-secondary) hover:text-(--ui-text-primary)'
                }`}
              >
                <span>{tab.label}</span>
                {tab.id === 'incidents' && activeIncidentCount > 0 ? (
                  <span className="font-mono tabular-nums text-(--ui-text-tertiary)">
                    ({activeIncidentCount})
                  </span>
                ) : null}
              </button>
            )
          })}
        </div>
      </nav>

      <Separator />

      {/* Active Tab Panel */}
      <main
        role="tabpanel"
        id={`fi-panel-${activeTab}`}
        aria-labelledby={`fi-tab-${activeTab}`}
        className="flex flex-1 flex-col gap-4"
      >
        {isOverview ? (
          <OverviewView
            systemHealth={systemHealthQuery.data}
            overview={overviewQuery.data}
            capabilitiesFreshness={capFreshQuery.data}
            activeIncidents={incidentsQuery.data}
            liveEvents={liveEvents}
            gatewayState={gatewayState}
            isLoading={systemHealthQuery.isPending && overviewQuery.isPending}
            error={primaryError}
            onRetry={handleRefresh}
            onSelectDomain={openDomain}
            onOpenIncidents={() => setActiveTab('incidents')}
            onOpenCollectors={() => setActiveTab('collectors')}
            onSelectIncident={openIncidentDetail}
          />
        ) : isDomains ? (
          <DomainsView
            ctx={ctx}
            selectedDomain={selectedDomain}
            systemHealth={systemHealthQuery.data}
            overview={overviewQuery.data}
            capabilitiesFreshness={capFreshQuery.data}
            onSelectDomain={(dom) => $selectedDomain.set(dom)}
            onBackToOverview={() => setActiveTab('overview')}
          />
        ) : isIncidents ? (
          <IncidentsView
            ctx={ctx}
            systemHealth={systemHealthQuery.data}
            sharedActiveIncidents={incidentsQuery.data}
            selectedIncidentId={selectedIncidentId}
            onSelectIncident={(id) => $selectedIncidentId.set(id)}
            onOpenDomain={openDomain}
            onOpenObservation={(obsId, dom) => openObservationDetail(obsId, dom)}
          />
        ) : isObservations ? (
          <ObservationsView
            ctx={ctx}
            systemHealth={systemHealthQuery.data}
            activeIncidents={incidentsQuery.data?.items ?? []}
            domainFilter={observationDomainFilter}
            selectedObservationId={selectedObservationId}
            onDomainFilterChange={(dom) => $observationDomainFilter.set(dom)}
            onSelectObservation={(id) => $selectedObservationId.set(id)}
            onOpenDomain={openDomain}
            onOpenIncident={openIncidentDetail}
          />
        ) : isCollectors ? (
          <CollectorsView
            ctx={ctx}
            capabilitiesFreshness={capFreshQuery.data}
            isLoading={capFreshQuery.isPending}
            error={capFreshQuery.error}
            selectedCollector={selectedCollector}
            onSelectCollector={(name) => $selectedCollector.set(name)}
            onRefresh={() => void capFreshQuery.refetch()}
            onOpenDomain={openDomain}
            onOpenObservation={(obsId, dom) => openObservationDetail(obsId, dom)}
          />
        ) : null}
      </main>
    </div>
  )
}
