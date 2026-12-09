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
  $selectedDomain,
  NAV_TABS,
  openDomain,
  setActiveTab,
} from '../state/navigation'
import { DomainsView } from './DomainsView'
import { OverviewView } from './OverviewView'
import { PlaceholderView } from './PlaceholderView'

export interface IntelligenceShellProps {
  ctx: PluginContext
}

export function IntelligenceShell({ ctx }: IntelligenceShellProps) {
  const activeTab = useValue($activeTab)
  const selectedDomain = useValue($selectedDomain)
  const liveEvents = useValue($liveState)
  const gatewayState = useValue(host.state.gateway)

  const isOverview = activeTab === 'overview'
  const isDomains = activeTab === 'domains'
  const needsSharedMeta = isOverview || isDomains

  // Shell, Overview, and Domains share identical React Query keys (zero duplicate requests).
  // Inactive tabs do not poll Overview-only endpoints while hidden.
  const systemHealthQuery = useSystemHealthQuery(ctx, true)
  const overviewQuery = useOverviewQuery(ctx, needsSharedMeta)
  const capFreshQuery = useCapabilitiesFreshnessQuery(ctx, needsSharedMeta)
  const incidentsQuery = useActiveIncidentsQuery(ctx, 10, isOverview)
  // Keep lightweight ping query available to confirm M1-A authenticated plugin API health.
  const pingQuery = usePingQuery(ctx, !needsSharedMeta)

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
    if (needsSharedMeta) {
      void overviewQuery.refetch()
      void capFreshQuery.refetch()
    }
    if (isOverview) {
      void incidentsQuery.refetch()
    } else if (!needsSharedMeta) {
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
            <FreshnessBadge
              stale={false}
              timestamp={systemHealthQuery.data.evaluated_at}
            />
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
        {activeTab === 'overview' ? (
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
          />
        ) : activeTab === 'domains' ? (
          <DomainsView
            ctx={ctx}
            selectedDomain={selectedDomain}
            systemHealth={systemHealthQuery.data}
            overview={overviewQuery.data}
            capabilitiesFreshness={capFreshQuery.data}
            onSelectDomain={(dom) => $selectedDomain.set(dom)}
            onBackToOverview={() => setActiveTab('overview')}
          />
        ) : (
          <PlaceholderView
            tab={activeTab}
            selectedDomain={selectedDomain}
            onBackToOverview={() => setActiveTab('overview')}
          />
        )}
      </main>
    </div>
  )
}
