import { Badge, type PluginContext } from '@hermes/plugin-sdk'
import { useMemo, useState } from 'react'
import {
  useActiveIncidentsQuery,
  useIncidentDetailQuery,
  useIncidentHistoryQuery,
} from '../api/queries'
import {
  ALL_DOMAINS,
  ALL_SEVERITIES,
  ApiClientError,
  type DomainName,
  type HealthSeverity,
  type IncidentRecord,
  type IncidentStatus,
  type IncidentsResponse,
  type SystemHealthAssessment,
} from '../api/types'
import { ActionButton } from '../components/ActionButton'
import { IncidentCard } from '../components/IncidentCard'
import { IncidentDetail } from '../components/IncidentDetail'
import { IncidentFilters, type IncidentViewMode } from '../components/IncidentFilters'
import { MetricCard } from '../components/MetricCard'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { DOMAIN_META, formatTimestampShort } from '../components/formatters'

export interface IncidentsViewProps {
  ctx: PluginContext
  systemHealth: SystemHealthAssessment | undefined
  sharedActiveIncidents: IncidentsResponse | undefined
  selectedIncidentId: string | null
  onSelectIncident: (incidentId: string | null) => void
  onOpenDomain: (domain: DomainName) => void
  onOpenObservation: (observationId: string, domain: DomainName) => void
}

function renderIncidentsError(error: unknown, onRetry: () => void) {
  if (error instanceof ApiClientError && error.kind === 'daemon_offline') {
    return (
      <StateBanner
        kind="daemon_offline"
        title="Fedora Intelligence daemon is unreachable"
        message="Unable to load incident records from fi-daemon.service."
        actionLabel="Retry"
        onAction={onRetry}
      />
    )
  }
  return (
    <StateBanner
      kind="error"
      title="Failed loading incident records"
      message={error instanceof Error ? error.message : String(error)}
      actionLabel="Retry"
      onAction={onRetry}
    />
  )
}

export function filterIncidentsBySearch(
  items: readonly IncidentRecord[],
  query: string
): IncidentRecord[] {
  const q = query.trim().toLowerCase()
  if (!q) return [...items]
  return items.filter(
    (inc) =>
      inc.title.toLowerCase().includes(q) ||
      inc.explanation.toLowerCase().includes(q) ||
      inc.rule_id.toLowerCase().includes(q) ||
      inc.incident_id.toLowerCase().includes(q) ||
      inc.provenance.toLowerCase().includes(q) ||
      (inc.correlation_key?.toLowerCase().includes(q) ?? false) ||
      inc.fingerprint.toLowerCase().includes(q)
  )
}

export function IncidentsView({
  ctx,
  systemHealth,
  sharedActiveIncidents,
  selectedIncidentId,
  onSelectIncident,
  onOpenDomain,
  onOpenObservation,
}: IncidentsViewProps) {
  const [mode, setMode] = useState<IncidentViewMode>('active')
  const [domain, setDomain] = useState<DomainName | 'all'>('all')
  const [severity, setSeverity] = useState<HealthSeverity | 'all'>('all')
  const [status, setStatus] = useState<IncidentStatus | 'all'>('all')
  const [limit, setLimit] = useState<number>(50)
  const [searchText, setSearchText] = useState<string>('')

  const useSharedActive =
    mode === 'active' && domain === 'all' && severity === 'all' && limit === 50

  // Deduplicate default active incidents with IntelligenceShell; only run separate query when filtered.
  const activeQuery = useActiveIncidentsQuery(
    ctx,
    {
      domain: domain === 'all' ? undefined : domain,
      severity: severity === 'all' ? undefined : severity,
      limit,
    },
    mode === 'active' && !useSharedActive
  )

  const historyQuery = useIncidentHistoryQuery(
    ctx,
    {
      domain: domain === 'all' ? undefined : domain,
      status: status === 'all' ? undefined : status,
      severity: severity === 'all' ? undefined : severity,
      limit,
    },
    mode === 'history'
  )

  const detailQuery = useIncidentDetailQuery(ctx, selectedIncidentId, selectedIncidentId !== null)

  const activeResponse = useSharedActive ? sharedActiveIncidents : activeQuery.data
  const currentResponse = mode === 'active' ? activeResponse : historyQuery.data
  const rawItems = currentResponse?.items ?? []

  const filteredItems = useMemo(
    () => filterIncidentsBySearch(rawItems, searchText),
    [rawItems, searchText]
  )

  // Summary counts derived strictly from actual backend incident data (never fabricated from observations).
  const activePool = sharedActiveIncidents?.items ?? activeResponse?.items ?? []
  const activeCount =
    sharedActiveIncidents?.count ?? systemHealth?.active_incident_count ?? activePool.length
  const historyItems = historyQuery.data?.items ?? []
  const resolvedCount = historyItems.filter((i) => i.status === 'resolved').length
  const latestActivity = useMemo(() => {
    const all = mode === 'history' ? historyItems : activePool
    if (all.length === 0) return null
    return all.reduce((latest, item) =>
      Date.parse(item.last_seen_at) > Date.parse(latest.last_seen_at) ? item : latest
    ).last_seen_at
  }, [mode, historyItems, activePool])

  const severityCounts = useMemo(() => {
    const counts = new Map<HealthSeverity, number>()
    for (const item of rawItems) {
      counts.set(item.severity, (counts.get(item.severity) ?? 0) + 1)
    }
    return ALL_SEVERITIES.filter((s) => (counts.get(s) ?? 0) > 0).map((s) => ({
      severity: s,
      count: counts.get(s) ?? 0,
    }))
  }, [rawItems])

  const domainCounts = useMemo(() => {
    const counts = new Map<DomainName, number>()
    for (const item of rawItems) {
      counts.set(item.domain, (counts.get(item.domain) ?? 0) + 1)
    }
    return ALL_DOMAINS.filter((d) => (counts.get(d) ?? 0) > 0).map((d) => ({
      domain: d,
      count: counts.get(d) ?? 0,
    }))
  }, [rawItems])

  const cachedSelected = useMemo(
    () =>
      selectedIncidentId
        ? rawItems.find((i) => i.incident_id === selectedIncidentId) ??
          activePool.find((i) => i.incident_id === selectedIncidentId) ??
          null
        : null,
    [selectedIncidentId, rawItems, activePool]
  )
  const resolvedDetailIncident = detailQuery.data?.incident ?? cachedSelected

  const listError = mode === 'active' ? activeQuery.error : historyQuery.error
  const isListLoading =
    mode === 'active'
      ? !useSharedActive && activeQuery.isPending && !activeQuery.data
      : historyQuery.isPending && !historyQuery.data

  const handleRefresh = () => {
    if (mode === 'active' && !useSharedActive) {
      void activeQuery.refetch()
    } else if (mode === 'history') {
      void historyQuery.refetch()
    }
    if (selectedIncidentId) {
      void detailQuery.refetch()
    }
  }

  const handleReset = () => {
    setDomain('all')
    setSeverity('all')
    setStatus('all')
    setSearchText('')
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Header */}
      <section
        aria-label="Incident center overview"
        className="fi-card flex flex-col gap-3.5 p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-col gap-0.5">
            <h2 className="text-sm font-semibold text-(--fi-text-primary)">Incident Center</h2>
            <p className="text-xs text-(--fi-text-secondary)">
              Correlated, deduplicated incidents managed by the deterministic fi-daemon
              IncidentEngine. Strictly read-only.
            </p>
          </div>
          <ActionButton intent="secondary" size="sm" onClick={handleRefresh}>
            Refresh Incidents
          </ActionButton>
        </div>

        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricCard label="Active Incidents" value={String(activeCount)} />
          <MetricCard
            label={mode === 'history' ? 'History Returned' : 'Matching View'}
            value={String(filteredItems.length)}
            subtext={`of ${rawItems.length} returned`}
          />
          <MetricCard
            label="Resolved (History)"
            value={mode === 'history' ? String(resolvedCount) : 'Open History tab'}
          />
          <MetricCard
            label="Recent Activity"
            value={latestActivity ? formatTimestampShort(latestActivity) : 'None'}
            mono
          />
        </div>

        {/* Severity & Domain Breakdowns */}
        {severityCounts.length > 0 || domainCounts.length > 0 ? (
          <div className="flex flex-wrap items-center gap-3 text-xs">
            {severityCounts.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-(--ui-text-tertiary)">By severity:</span>
                {severityCounts.map(({ severity: sev, count }) => (
                  <span key={sev} className="inline-flex items-center gap-1">
                    <SeverityBadge severity={sev} />
                    <span className="font-mono tabular-nums text-(--ui-text-secondary)">
                      {count}
                    </span>
                  </span>
                ))}
              </div>
            ) : null}

            {domainCounts.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-(--ui-text-tertiary)">By domain:</span>
                {domainCounts.map(({ domain: dom, count }) => (
                  <Badge key={dom} variant="default">
                    {DOMAIN_META[dom].glyph} {DOMAIN_META[dom].label}: {count}
                  </Badge>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      {/* Filters */}
      <IncidentFilters
        mode={mode}
        domain={domain}
        severity={severity}
        status={status}
        limit={limit}
        searchText={searchText}
        onModeChange={(next) => {
          setMode(next)
          if (next === 'active') setStatus('all')
        }}
        onDomainChange={setDomain}
        onSeverityChange={setSeverity}
        onStatusChange={setStatus}
        onLimitChange={setLimit}
        onSearchChange={setSearchText}
        onReset={handleReset}
      />

      {listError ? renderIncidentsError(listError, handleRefresh) : null}

      {/* Main Content + Detail Panel */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section
          aria-label={mode === 'active' ? 'Active incidents list' : 'Incident history list'}
          className={`flex flex-col gap-2.5 ${selectedIncidentId ? 'lg:col-span-7' : 'lg:col-span-12'}`}
        >
          {isListLoading ? (
            <StateBanner
              kind="loading"
              title={`Loading ${mode === 'active' ? 'active incidents' : 'incident history'}...`}
              message="Querying bounded read-only incident records from fi-daemon."
            />
          ) : filteredItems.length === 0 ? (
            <StateBanner
              kind="empty"
              title={
                mode === 'active'
                  ? 'No active incidents match current filters'
                  : 'No historical incidents match current filters'
              }
              message={
                rawItems.length === 0
                  ? 'Informational conditions (such as Hermes Webapp TCP 9120 or threshold-controlled battery pause) are not promoted to incidents.'
                  : 'Clear or relax the active filter criteria to view other incident records.'
              }
            />
          ) : (
            filteredItems.map((inc) => (
              <IncidentCard
                key={inc.incident_id}
                incident={inc}
                selected={inc.incident_id === selectedIncidentId}
                onSelect={(id) => onSelectIncident(id === selectedIncidentId ? null : id)}
              />
            ))
          )}
        </section>

        {selectedIncidentId ? (
          <div className="lg:col-span-5">
            <IncidentDetail
              incidentId={selectedIncidentId}
              incident={resolvedDetailIncident}
              domainAssessment={
                resolvedDetailIncident
                  ? systemHealth?.domains[resolvedDetailIncident.domain] ?? null
                  : null
              }
              isLoading={detailQuery.isPending}
              error={detailQuery.error}
              onClose={() => onSelectIncident(null)}
              onOpenDomain={onOpenDomain}
              onOpenObservation={onOpenObservation}
            />
          </div>
        ) : null}
      </div>
    </div>
  )
}
