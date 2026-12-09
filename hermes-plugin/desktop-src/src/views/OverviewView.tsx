import { Badge, Button, Separator } from '@hermes/plugin-sdk'
import {
  ALL_DOMAINS,
  ApiClientError,
  type CapabilitiesFreshnessResponse,
  type DomainName,
  type IncidentsResponse,
  type OverviewResponse,
  type SystemHealthAssessment,
} from '../api/types'
import { AvailabilityBadge } from '../components/AvailabilityBadge'
import { FreshnessBadge } from '../components/FreshnessBadge'
import { ProgressBar } from '../components/ProgressBar'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { DOMAIN_META, formatBytes, formatUptime } from '../components/formatters'
import type { LiveEventState } from '../state/navigation'

export interface OverviewViewProps {
  systemHealth: SystemHealthAssessment | undefined
  overview: OverviewResponse | undefined
  capabilitiesFreshness: CapabilitiesFreshnessResponse | undefined
  activeIncidents: IncidentsResponse | undefined
  liveEvents: LiveEventState
  gatewayState: unknown
  isLoading: boolean
  error: unknown
  onRetry: () => void
  onSelectDomain: (domain: DomainName) => void
  onOpenIncidents: () => void
  onOpenCollectors: () => void
  onSelectIncident?: (incidentId: string) => void
}

function renderErrorBanner(error: unknown, onRetry: () => void) {
  if (error instanceof ApiClientError) {
    if (error.kind === 'daemon_offline') {
      return (
        <StateBanner
          kind="daemon_offline"
          title="Fedora Intelligence daemon is unreachable"
          message="fi-daemon.service is not responding on its private AF_UNIX socket. Check `systemctl --user status fi-daemon.service`."
          actionLabel="Retry"
          onAction={onRetry}
        />
      )
    }
    if (error.kind === 'plugin_disabled') {
      return (
        <StateBanner
          kind="error"
          title="Plugin API route unavailable (404)"
          message="Ensure the plugin is enabled via `hermes plugins enable fedora-intelligence` and `hermes-gateway.service` is running."
          actionLabel="Retry"
          onAction={onRetry}
        />
      )
    }
    return (
      <StateBanner
        kind="error"
        title={`API request error (${error.kind})`}
        message={error.message}
        actionLabel="Retry"
        onAction={onRetry}
      />
    )
  }

  return (
    <StateBanner
      kind="error"
      message={String(error ?? 'Unexpected error loading Fedora Intelligence data')}
      actionLabel="Retry"
      onAction={onRetry}
    />
  )
}

export function OverviewView({
  systemHealth,
  overview,
  capabilitiesFreshness,
  activeIncidents,
  liveEvents,
  gatewayState,
  isLoading,
  error,
  onRetry,
  onSelectDomain,
  onOpenIncidents,
  onOpenCollectors,
  onSelectIncident,
}: OverviewViewProps) {
  if (isLoading && !systemHealth && !overview) {
    return (
      <div className="flex flex-col gap-4">
        <StateBanner
          kind="loading"
          title="Loading Fedora Intelligence overview..."
          message="Querying cached read-only system health, domain assessments, and collector freshness."
        />
      </div>
    )
  }

  const collectors = capabilitiesFreshness?.collectors ?? []
  const collectorByName = new Map(collectors.map((c) => [c.collector, c]))
  const availableCollectors = collectors.filter((c) => c.capability.status === 'available').length
  const staleCollectors = collectors.filter((c) => c.freshness?.stale === true).length
  const hostMetrics = overview?.host_metrics ?? null
  const incidentItems = activeIncidents?.items ?? []
  const totalLiveEvents = liveEvents.socketCount + liveEvents.eventBusCount

  const incidentsByDomain = new Map<DomainName, number>()
  for (const inc of incidentItems) {
    incidentsByDomain.set(inc.domain, (incidentsByDomain.get(inc.domain) ?? 0) + 1)
  }

  const memUsedBytes =
    hostMetrics &&
    hostMetrics.mem_total_bytes !== null &&
    hostMetrics.mem_available_bytes !== null
      ? Math.max(0, hostMetrics.mem_total_bytes - hostMetrics.mem_available_bytes)
      : null

  return (
    <div className="flex flex-col gap-5">
      {error ? renderErrorBanner(error, onRetry) : null}

      {staleCollectors > 0 ? (
        <StateBanner
          kind="stale"
          title={`${staleCollectors} collector(s) reporting stale telemetry`}
          message="Cached observations exceeded their freshness window. Collector availability and data freshness are tracked independently."
          actionLabel="Inspect Collectors"
          onAction={onOpenCollectors}
        />
      ) : null}

      {/* Overall System Health Summary */}
      {systemHealth ? (
        <section
          aria-label="Overall system health"
          className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
                System Health
              </span>
              <SeverityBadge severity={systemHealth.overall_severity} />
              <AvailabilityBadge
                availability={overview ? 'available' : error ? 'unavailable' : 'unknown'}
              />
            </div>
            <FreshnessBadge stale={staleCollectors > 0} timestamp={systemHealth.evaluated_at} />
          </div>
          <p className="text-sm text-(--ui-text-primary)">{systemHealth.summary}</p>
          <div className="flex flex-wrap items-center gap-3 text-xs text-(--ui-text-secondary)">
            <span>Confidence: {systemHealth.confidence}</span>
            <span>·</span>
            <span className="tabular-nums">
              Active incidents: {systemHealth.active_incident_count}
            </span>
            <span>·</span>
            <span>
              PSI thresholds: {systemHealth.psi_thresholds_enabled ? 'enabled' : 'disabled'}
            </span>
            {collectors.length > 0 ? (
              <>
                <span>·</span>
                <span className="tabular-nums">
                  Collectors: {availableCollectors}/{collectors.length} available
                </span>
              </>
            ) : null}
          </div>
        </section>
      ) : !error ? (
        <StateBanner
          kind="empty"
          title="System health not yet evaluated"
          message="Waiting for initial domain observations from fi-daemon."
        />
      ) : null}

      {/* Six Domain Summary Cards */}
      {systemHealth ? (
        <section aria-label="Domain health summaries" className="flex flex-col gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
              Intelligence Domains
            </h2>
            <span className="text-xs text-(--ui-text-tertiary)">
              Select any domain to open its dedicated view
            </span>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {ALL_DOMAINS.map((domain) => {
              const meta = DOMAIN_META[domain]
              const assessment = systemHealth.domains[domain]
              const colInfo = collectorByName.get(domain)
              const domIncidents = incidentsByDomain.get(domain) ?? 0
              const unavailCount = colInfo?.capability.unavailable_features.length ?? 0

              return (
                <button
                  key={domain}
                  type="button"
                  onClick={() => onSelectDomain(domain)}
                  className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-3.5 text-left transition-colors hover:border-(--ui-text-secondary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-sm font-medium text-(--ui-text-primary)">
                      <span aria-hidden="true" className="text-(--ui-text-secondary)">
                        {meta.glyph}
                      </span>
                      <span>{meta.label}</span>
                    </span>
                    <SeverityBadge severity={assessment.severity} />
                  </div>
                  <p className="text-xs text-(--ui-text-secondary)">{assessment.summary}</p>
                  <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-1 text-xs text-(--ui-text-tertiary)">
                    <span className="tabular-nums">
                      {assessment.observation_count} obs
                      {domIncidents > 0 ? ` · ${domIncidents} inc` : ''}
                      {unavailCount > 0 ? ` · ${unavailCount} limited` : ''}
                    </span>
                    <FreshnessBadge
                      stale={assessment.stale || colInfo?.freshness?.stale === true}
                      ageSeconds={colInfo?.freshness?.age_seconds ?? null}
                      timestamp={assessment.evaluated_at}
                    />
                  </div>
                </button>
              )
            })}
          </div>
        </section>
      ) : null}

      {/* Active Incidents Preview */}
      <section aria-label="Active incidents" className="flex flex-col gap-2.5">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Active Incidents ({incidentItems.length})
          </h2>
          <Button variant="default" onClick={onOpenIncidents}>
            Open Incident Center
          </Button>
        </div>
        {incidentItems.length === 0 ? (
          <StateBanner
            kind="empty"
            title="No active incidents"
            message="Informational observations (such as Hermes Webapp port 9120 or battery threshold-controlled pause) are kept separate from incidents."
          />
        ) : (
          <div className="flex flex-col gap-2">
            {incidentItems.slice(0, 3).map((inc) => (
              <button
                key={inc.incident_id}
                type="button"
                onClick={() => (onSelectIncident ? onSelectIncident(inc.incident_id) : onOpenIncidents())}
                className="flex w-full flex-wrap items-center justify-between gap-2 rounded-lg border border-(--ui-border) p-3 text-left transition-colors hover:border-(--ui-text-secondary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
              >
                <div className="flex flex-col gap-0.5">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={inc.severity} />
                    <span className="text-xs font-medium text-(--ui-text-primary)">{inc.title}</span>
                  </div>
                  <span className="text-xs text-(--ui-text-secondary)">{inc.explanation}</span>
                </div>
                <div className="flex items-center gap-2 text-xs text-(--ui-text-tertiary)">
                  <Badge variant="default">{DOMAIN_META[inc.domain].label}</Badge>
                  <span className="tabular-nums">{inc.occurrence_count}x</span>
                </div>
              </button>
            ))}
          </div>
        )}
      </section>

      <Separator />

      {/* Host Vitals + Telemetry Status */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <section
          aria-label="Host vitals"
          className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
              Host Vitals
            </span>
            {hostMetrics?.uptime_seconds !== null && hostMetrics?.uptime_seconds !== undefined ? (
              <span className="font-mono text-xs tabular-nums text-(--ui-text-tertiary)">
                Uptime: {formatUptime(hostMetrics.uptime_seconds)}
              </span>
            ) : null}
          </div>
          {hostMetrics ? (
            <>
              <div className="text-xs text-(--ui-text-secondary)">
                {hostMetrics.hostname ?? 'Host'} · {hostMetrics.os_pretty_name ?? 'Fedora Workstation'}{' '}
                · Kernel {hostMetrics.kernel_release ?? 'unknown'}
              </div>
              {hostMetrics.cpu_usage_percent !== null ? (
                <ProgressBar label="CPU Utilization" value={hostMetrics.cpu_usage_percent} />
              ) : null}
              {hostMetrics.mem_used_percent !== null ? (
                <ProgressBar
                  label="Memory Utilization"
                  value={hostMetrics.mem_used_percent}
                  valueText={`${hostMetrics.mem_used_percent.toFixed(1)}% (${formatBytes(memUsedBytes)} used · ${formatBytes(hostMetrics.mem_available_bytes)} free)`}
                />
              ) : null}
              {hostMetrics.load_avg_1m !== null ? (
                <div className="font-mono text-xs tabular-nums text-(--ui-text-tertiary)">
                  Load average: {hostMetrics.load_avg_1m.toFixed(2)} /{' '}
                  {hostMetrics.load_avg_5m?.toFixed(2) ?? '-'} /{' '}
                  {hostMetrics.load_avg_15m?.toFixed(2) ?? '-'}
                </div>
              ) : null}
            </>
          ) : (
            <span className="text-xs text-(--ui-text-tertiary)">Host metrics unavailable.</span>
          )}
        </section>

        <section
          aria-label="Daemon and gateway telemetry status"
          className="flex flex-col gap-2.5 rounded-lg border border-(--ui-border) p-4"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
              Telemetry & Daemon Status
            </span>
            <AvailabilityBadge
              availability={overview ? 'available' : error ? 'unavailable' : 'unknown'}
            />
          </div>
          {overview ? (
            <div className="font-mono text-xs tabular-nums text-(--ui-text-secondary)">
              fi-daemon v{overview.daemon.daemon_version} · PID {overview.daemon.pid} · SQLite v
              {overview.daemon.db_schema_version} ({overview.daemon.db_wal_mode ? 'WAL' : 'std'}) ·
              D-Bus {overview.daemon.dbus_registered ? 'on' : 'off'}
            </div>
          ) : null}
          <div className="font-mono text-xs tabular-nums text-(--ui-text-tertiary)">
            Gateway heartbeats: {totalLiveEvents} (ws={liveEvents.socketCount}, bus=
            {liveEvents.eventBusCount}, seq={liveEvents.lastSeq ?? '-'}) · Gateway:{' '}
            {String(gatewayState ?? 'unknown')}
          </div>
          <p className="text-xs text-(--ui-text-tertiary)">
            Gateway WebSocket ticks confirm plugin liveness only; domain telemetry refreshes on
            backend-aligned REST polling tiers without triggering collectors.
          </p>
        </section>
      </div>
    </div>
  )
}
