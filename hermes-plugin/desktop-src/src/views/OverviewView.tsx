import { Badge, Button, Separator } from '@hermes/plugin-sdk'
import { ALL_DOMAINS, ApiClientError, type CapabilitiesFreshnessResponse, type DomainName, type IncidentsResponse, type OverviewResponse, type SystemHealthAssessment } from '../api/types'
import { AvailabilityBadge } from '../components/AvailabilityBadge'
import { FreshnessBadge } from '../components/FreshnessBadge'
import { ProgressBar } from '../components/ProgressBar'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import type { LiveEventState } from '../state/navigation'

const DOMAIN_LABELS: Record<DomainName, string> = {
  hardware: 'Hardware',
  power: 'Power',
  storage: 'Storage',
  network: 'Network',
  security: 'Security',
  services: 'Services',
}

function formatBytesGiB(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return 'Unavailable'
  return `${(bytes / (1024 ** 3)).toFixed(1)} GiB`
}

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
  const availableCollectors = collectors.filter((c) => c.capability.status === 'available').length
  const staleCollectors = collectors.filter((c) => c.freshness?.stale === true).length
  const hostMetrics = overview?.host_metrics ?? null
  const incidentItems = activeIncidents?.items ?? []
  const totalLiveEvents = liveEvents.socketCount + liveEvents.eventBusCount

  return (
    <div className="flex flex-col gap-5">
      {error ? renderErrorBanner(error, onRetry) : null}

      {staleCollectors > 0 ? (
        <StateBanner
          kind="stale"
          title={`${staleCollectors} collector(s) reporting stale telemetry`}
          message="Cached observations exceeded their freshness window. Availability and freshness are tracked independently."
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
            <div className="flex items-center gap-2">
              <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
                System Health
              </span>
              <SeverityBadge severity={systemHealth.overall_severity} />
            </div>
            <FreshnessBadge
              stale={staleCollectors > 0}
              timestamp={systemHealth.evaluated_at}
            />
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
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
              Intelligence Domains
            </h2>
            <span className="text-xs text-(--ui-text-tertiary)">
              Select a domain to explore (detailed panels arriving in M1-D2)
            </span>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {ALL_DOMAINS.map((domain) => {
              const assessment = systemHealth.domains[domain]
              const hasQualityNotes = assessment.data_quality_notes.length > 0
              return (
                <button
                  key={domain}
                  type="button"
                  onClick={() => onSelectDomain(domain)}
                  className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-3.5 text-left transition-colors hover:border-(--ui-text-secondary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium text-(--ui-text-primary)">
                      {DOMAIN_LABELS[domain]}
                    </span>
                    <SeverityBadge severity={assessment.severity} />
                  </div>
                  <p className="text-xs text-(--ui-text-secondary)">{assessment.summary}</p>
                  <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-1 text-xs text-(--ui-text-tertiary)">
                    <span className="tabular-nums">{assessment.observation_count} obs</span>
                    {assessment.stale ? (
                      <FreshnessBadge stale={true} timestamp={assessment.evaluated_at} />
                    ) : hasQualityNotes ? (
                      <span>{assessment.data_quality_notes.length} note(s)</span>
                    ) : (
                      <span>Confidence: {assessment.confidence}</span>
                    )}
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
            message="Informational observations (such as Hermes Webapp port 9120 or battery threshold-controlled pause) are tracked separately."
          />
        ) : (
          <div className="flex flex-col gap-2">
            {incidentItems.slice(0, 3).map((inc) => (
              <div
                key={inc.incident_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-(--ui-border) p-3"
              >
                <div className="flex flex-col gap-0.5">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={inc.severity} />
                    <span className="text-xs font-medium text-(--ui-text-primary)">{inc.title}</span>
                  </div>
                  <span className="text-xs text-(--ui-text-secondary)">{inc.explanation}</span>
                </div>
                <div className="flex items-center gap-2 text-xs text-(--ui-text-tertiary)">
                  <Badge variant="default">{DOMAIN_LABELS[inc.domain]}</Badge>
                  <span className="tabular-nums">{inc.occurrence_count}x</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <Separator />

      {/* Host Vitals + Daemon / Live Event Status */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <section
          aria-label="Host vitals"
          className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4"
        >
          <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Host Vitals
          </span>
          {hostMetrics ? (
            <>
              <div className="text-xs text-(--ui-text-secondary)">
                {hostMetrics.os_pretty_name ?? 'Fedora Workstation'} · Kernel{' '}
                {hostMetrics.kernel_release ?? 'unknown'}
              </div>
              {hostMetrics.cpu_usage_percent !== null ? (
                <ProgressBar label="CPU Usage" value={hostMetrics.cpu_usage_percent} />
              ) : null}
              {hostMetrics.mem_used_percent !== null ? (
                <ProgressBar
                  label="Memory Usage"
                  value={hostMetrics.mem_used_percent}
                  valueText={`${hostMetrics.mem_used_percent.toFixed(1)}% (${formatBytesGiB(hostMetrics.mem_available_bytes)} free)`}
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
              Daemon & Event Stream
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
            Push ticks: {totalLiveEvents} (ws={liveEvents.socketCount}, bus=
            {liveEvents.eventBusCount}, seq={liveEvents.lastSeq ?? '-'})
          </div>
          <div className="text-xs text-(--ui-text-tertiary)">
            Gateway state: {String(gatewayState ?? 'unknown')}
          </div>
        </section>
      </div>
    </div>
  )
}
