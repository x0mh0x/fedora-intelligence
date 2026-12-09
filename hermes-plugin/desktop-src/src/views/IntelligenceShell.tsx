import { Button, host, useValue, type PluginContext } from '@hermes/plugin-sdk'
import {
  useActiveIncidentsQuery,
  useCapabilitiesFreshnessQuery,
  useOverviewQuery,
  usePingQuery,
  useSystemHealthQuery,
} from '../api/queries'
import { FreshnessBadge } from '../components/FreshnessBadge'
import { SeverityBadge } from '../components/SeverityBadge'
import { StyleSheet } from '../design/StyleSheet'
import { FedoraEmblemIcon, TabIcon, UiIcon } from '../design/icons'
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
  const currentTabMeta = NAV_TABS.find((t) => t.id === activeTab)

  return (
    <div className="fi-root">
      <StyleSheet />
      <div className="fi-shell text-sm">
        {/* Application Header */}
        <header className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex min-w-0 items-center gap-3">
            <span className="fi-emblem" aria-hidden="true">
              <FedoraEmblemIcon size={18} />
            </span>
            <div className="flex min-w-0 flex-col gap-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-base font-semibold tracking-tight text-(--fi-text-primary)">
                  Fedora Intelligence
                </h1>
                <span className="fi-pill fi-pill-accent">
                  <UiIcon name="lock" size={11} />
                  <span>Read-Only</span>
                </span>
                {systemHealthQuery.data ? (
                  <SeverityBadge severity={systemHealthQuery.data.overall_severity} />
                ) : null}
              </div>
              <p className="fi-break text-xs text-(--fi-text-muted)">
                {overviewQuery.data?.host_metrics?.os_pretty_name
                  ? `${overviewQuery.data.host_metrics.os_pretty_name} · Native Hermes Desktop Intelligence`
                  : currentTabMeta?.description ??
                    'Native Fedora Workstation intelligence layer inside Hermes Desktop'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {systemHealthQuery.data ? (
              <FreshnessBadge stale={false} timestamp={systemHealthQuery.data.evaluated_at} />
            ) : null}
            <Button variant="default" disabled={isFetching} onClick={handleRefresh}>
              <span className="inline-flex items-center gap-1.5">
                <UiIcon name="refresh" size={13} />
                <span>{isFetching ? 'Refreshing...' : 'Refresh'}</span>
              </span>
            </Button>
          </div>
        </header>

        {/* Adwaita Segmented Pill Navigation (5 top-level tabs inside single Hermes route) */}
        <nav aria-label="Fedora Intelligence sections" className="flex flex-wrap items-center justify-between gap-3">
          <div role="tablist" aria-label="Fedora Intelligence views" className="fi-tabbar">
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
                  className="fi-tab"
                >
                  <TabIcon tab={tab.id} size={14} />
                  <span>{tab.label}</span>
                  {tab.id === 'incidents' && activeIncidentCount > 0 ? (
                    <span
                      className="inline-flex h-4 min-w-4 items-center justify-center rounded-full px-1 font-mono text-[10px] font-semibold tabular-nums"
                      style={{
                        background: 'var(--fi-attention-soft)',
                        color: 'var(--fi-attention-text)',
                      }}
                    >
                      ({activeIncidentCount})
                    </span>
                  ) : null}
                </button>
              )
            })}
          </div>
        </nav>

        {/* Active Tab Panel */}
        <main
          role="tabpanel"
          id={`fi-panel-${activeTab}`}
          aria-labelledby={`fi-tab-${activeTab}`}
          className="flex min-w-0 flex-1 flex-col gap-4"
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
    </div>
  )
}
