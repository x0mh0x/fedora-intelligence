import { Badge } from '@hermes/plugin-sdk'
import {
  ALL_DOMAINS,
  ApiClientError,
  type CapabilitiesFreshnessResponse,
  type CapabilityFreshnessItem,
  type DomainName,
  type IncidentsResponse,
  type OverviewResponse,
  type SystemHealthAssessment,
} from '../api/types'
import { ActionButton } from '../components/ActionButton'
import { AvailabilityBadge } from '../components/AvailabilityBadge'
import { FreshnessBadge } from '../components/FreshnessBadge'
import { ProgressBar } from '../components/ProgressBar'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { SystemHealthMatrix } from '../components/SystemHealthMatrix'
import { DOMAIN_META, formatBytes, formatUptime } from '../components/formatters'
import { DomainIcon, UiIcon } from '../design/icons'
import { SEVERITY_CSS_VARS } from '../design/tokens'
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
          message="fi-daemon.service is not responding over the private user socket. Start or inspect fi-daemon.service and retry."
          actionLabel="Retry"
          onAction={onRetry}
        />
      )
    }
    if (error.kind === 'unauthorized') {
      return (
        <StateBanner
          kind="error"
          title="Gateway authentication required"
          message="Hermes Gateway rejected the request (HTTP 401). Confirm your Hermes Desktop session is connected."
          actionLabel="Retry"
          onAction={onRetry}
        />
      )
    }
    if (error.kind === 'malformed_response') {
      return (
        <StateBanner
          kind="error"
          title="Unexpected daemon response"
          message={`Contract validation failed on ${error.endpoint}: ${error.message}`}
          actionLabel="Retry"
          onAction={onRetry}
        />
      )
    }
  }

  return (
    <StateBanner
      kind="error"
      title="Failed to load Fedora Intelligence telemetry"
      message={error instanceof Error ? error.message : String(error)}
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
  if (error && !systemHealth && !overview) {
    return <div className="flex flex-col gap-4">{renderErrorBanner(error, onRetry)}</div>
  }

  if (isLoading && !systemHealth && !overview) {
    return (
      <div className="flex flex-col gap-4">
        <StateBanner
          kind="loading"
          title="Loading Fedora Workstation intelligence..."
          message="Querying cached read-only assessments from fi-daemon via Hermes Gateway."
        />
      </div>
    )
  }

  const collectors = capabilitiesFreshness?.collectors ?? []
  const collectorByName = new Map<string, CapabilityFreshnessItem>()
  for (const item of collectors) {
    collectorByName.set(item.collector, item)
  }

  const staleCollectors = collectors.filter((c) => c.freshness?.stale === true)
  const degradedCollectors = collectors.filter((c) => c.capability.status !== 'available')
  const availableCollectors = collectors.filter((c) => c.capability.status === 'available').length
  const totalLiveEvents = liveEvents.socketCount + liveEvents.eventBusCount

  const hostMetrics = overview?.host_metrics ?? null
  const memUsedBytes =
    hostMetrics?.mem_total_bytes !== null &&
    hostMetrics?.mem_total_bytes !== undefined &&
    hostMetrics?.mem_available_bytes !== null &&
    hostMetrics?.mem_available_bytes !== undefined
      ? Math.max(0, hostMetrics.mem_total_bytes - hostMetrics.mem_available_bytes)
      : null

  const incidentItems = activeIncidents?.items ?? []
  const incidentsByDomain = new Map<DomainName, number>()
  for (const inc of incidentItems) {
    incidentsByDomain.set(inc.domain, (incidentsByDomain.get(inc.domain) ?? 0) + 1)
  }

  const overallSeverity = systemHealth?.overall_severity ?? 'unknown'
  const overallVars = SEVERITY_CSS_VARS[overallSeverity]

  return (
    <div className="flex flex-col gap-5">
      {error ? renderErrorBanner(error, onRetry) : null}

      {staleCollectors.length > 0 ? (
        <StateBanner
          kind="stale"
          title={`${staleCollectors.length} collector(s) reporting stale telemetry`}
          message={`Stale collectors: ${staleCollectors.map((c) => c.collector).join(', ')}.`}
          actionLabel="Inspect Collectors"
          onAction={onOpenCollectors}
        />
      ) : null}

      {/* Row 1: Bento Hero (8 cols System Health Matrix + 4 cols Daemon & Collection Pulse) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section
          aria-label="Overall system health"
          className="fi-card flex flex-col justify-between gap-4 p-5 lg:col-span-8"
          style={{ borderTop: `2.5px solid ${overallVars.color}` }}
        >
          <div className="flex flex-col gap-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="fi-section-title">System Health</span>
                <SeverityBadge severity={overallSeverity} />
                <AvailabilityBadge
                  availability={
                    degradedCollectors.length > 0
                      ? 'degraded'
                      : systemHealth
                        ? 'available'
                        : 'unknown'
                  }
                />
              </div>
              <FreshnessBadge
                stale={staleCollectors.length > 0 ? true : systemHealth ? false : null}
                timestamp={systemHealth?.evaluated_at ?? overview?.generated_at}
              />
            </div>

            <p className="fi-break text-sm font-medium leading-relaxed text-(--fi-text-primary)">
              {systemHealth?.summary ?? 'Waiting for initial deterministic health assessment.'}
            </p>

            <div className="flex flex-wrap items-center gap-3 text-xs text-(--fi-text-muted)">
              <span>Confidence: {systemHealth?.confidence ?? 'unknown'}</span>
              <span>·</span>
              <span className="tabular-nums">
                Active incidents: {systemHealth?.active_incident_count ?? incidentItems.length}
              </span>
              <span>·</span>
              <span>
                PSI thresholds: {systemHealth?.psi_thresholds_enabled ? 'enabled' : 'disabled'}
              </span>
            </div>
          </div>

          {systemHealth ? (
            <SystemHealthMatrix systemHealth={systemHealth} onSelectDomain={onSelectDomain} />
          ) : null}
        </section>

        <section
          aria-label="Daemon and gateway telemetry status"
          className="fi-card flex flex-col justify-between gap-3.5 p-5 lg:col-span-4"
        >
          <div className="flex flex-col gap-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="fi-section-title">Telemetry & Daemon Status</span>
              <AvailabilityBadge
                availability={overview ? 'available' : error ? 'unavailable' : 'unknown'}
              />
            </div>

            {overview ? (
              <div className="fi-card-inset flex flex-col gap-1 p-3 font-mono text-xs tabular-nums text-(--fi-text-secondary)">
                <span className="font-semibold text-(--fi-text-primary)">
                  fi-daemon v{overview.daemon.daemon_version} · PID {overview.daemon.pid}
                </span>
                <span>
                  SQLite v{overview.daemon.db_schema_version} (
                  {overview.daemon.db_wal_mode ? 'WAL' : 'std'}) · D-Bus{' '}
                  {overview.daemon.dbus_registered ? 'on' : 'off'}
                </span>
                {collectors.length > 0 ? (
                  <span>
                    Collectors: {availableCollectors}/{collectors.length} available
                  </span>
                ) : null}
              </div>
            ) : null}

            <div className="fi-break font-mono text-[11px] tabular-nums text-(--fi-text-muted)">
              Gateway heartbeats: {totalLiveEvents} (ws={liveEvents.socketCount}, bus=
              {liveEvents.eventBusCount}, seq={liveEvents.lastSeq ?? '-'}) · Gateway:{' '}
              {String(gatewayState ?? 'unknown')}
            </div>

            <p className="text-xs leading-relaxed text-(--fi-text-muted)">
              Gateway WebSocket ticks confirm plugin liveness only; domain telemetry refreshes on
              backend-aligned REST polling tiers without triggering collectors.
            </p>
          </div>

          <div className="flex justify-end">
            <ActionButton intent="secondary" size="sm" onClick={onOpenCollectors}>
              Inspect Collectors
            </ActionButton>
          </div>
        </section>
      </div>

      {/* Row 2: Six Domain Bento Cards */}
      {systemHealth ? (
        <section aria-label="Domain health summaries" className="flex flex-col gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="fi-section-title">Intelligence Domains</h2>
            <span className="text-xs text-(--fi-text-muted)">
              Select any domain to open its dedicated view
            </span>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {ALL_DOMAINS.map((domain) => {
              const meta = DOMAIN_META[domain]
              const assessment = systemHealth.domains[domain]
              const sevVars = SEVERITY_CSS_VARS[assessment.severity]
              const colInfo = collectorByName.get(domain)
              const domIncidents = incidentsByDomain.get(domain) ?? 0
              const unavailCount = colInfo?.capability.unavailable_features.length ?? 0

              return (
                <button
                  key={domain}
                  type="button"
                  onClick={() => onSelectDomain(domain)}
                  className="fi-card-interactive flex flex-col gap-2.5 p-4 text-left"
                  style={{ borderLeft: `3px solid ${sevVars.color}` }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2.5 text-sm font-semibold text-(--fi-text-primary)">
                      <span
                        className="fi-icon-badge"
                        style={{
                          background: sevVars.soft,
                          borderColor: sevVars.border,
                          color: sevVars.text,
                        }}
                      >
                        <DomainIcon domain={domain} size={15} />
                      </span>
                      <span>{meta.label}</span>
                    </span>
                    <SeverityBadge severity={assessment.severity} />
                  </div>

                  <p className="fi-break text-xs leading-relaxed text-(--fi-text-secondary)">
                    {assessment.summary}
                  </p>

                  <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] text-(--fi-text-muted)">
                    <span className="tabular-nums">
                      {assessment.observation_count} obs
                      {domIncidents > 0 ? ` · ${domIncidents} inc` : ''}
                      {unavailCount > 0 ? ` · ${unavailCount} limited` : ''}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <FreshnessBadge
                        stale={assessment.stale || colInfo?.freshness?.stale === true}
                        ageSeconds={colInfo?.freshness?.age_seconds ?? null}
                        timestamp={assessment.evaluated_at}
                      />
                      <UiIcon name="chevron-right" size={12} className="text-(--fi-text-subtle)" />
                    </div>
                  </div>
                </button>
              )
            })}
          </div>
        </section>
      ) : null}

      {/* Row 3: Host & Hardware Vitals (6 cols) + Active Incidents Preview (6 cols) */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section
          aria-label="Host vitals"
          className="fi-card flex flex-col gap-3 p-4 lg:col-span-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="fi-section-title">Host & System Vitals</span>
            <div className="flex items-center gap-2 font-mono text-[11px] text-(--fi-text-muted)">
              <span>{hostMetrics?.hostname ?? 'Unknown host'}</span>
              {hostMetrics?.uptime_seconds !== null && hostMetrics?.uptime_seconds !== undefined ? (
                <>
                  <span>·</span>
                  <span>Up {formatUptime(hostMetrics.uptime_seconds)}</span>
                </>
              ) : null}
            </div>
          </div>

          {hostMetrics ? (
            <>
              <div className="fi-break text-xs text-(--fi-text-secondary)">
                {hostMetrics.os_pretty_name ?? 'Fedora Linux'} · kernel{' '}
                <span className="font-mono">{hostMetrics.kernel_release ?? 'unknown'}</span>
              </div>
              {hostMetrics.cpu_usage_percent !== null ? (
                <ProgressBar label="CPU Utilization" value={hostMetrics.cpu_usage_percent} />
              ) : (
                <div className="text-xs text-(--fi-text-muted)">CPU utilization: unavailable</div>
              )}
              {hostMetrics.mem_used_percent !== null ? (
                <ProgressBar
                  label="Memory Utilization"
                  value={hostMetrics.mem_used_percent}
                  valueText={`${hostMetrics.mem_used_percent.toFixed(1)}% (${formatBytes(memUsedBytes)} used / ${formatBytes(hostMetrics.mem_available_bytes)} free)`}
                />
              ) : (
                <div className="text-xs text-(--fi-text-muted)">Memory utilization: unavailable</div>
              )}
              {hostMetrics.load_avg_1m !== null ? (
                <div className="fi-card-inset px-3 py-2 font-mono text-xs tabular-nums text-(--fi-text-muted)">
                  Load average: {hostMetrics.load_avg_1m.toFixed(2)} /{' '}
                  {hostMetrics.load_avg_5m?.toFixed(2) ?? '-'} /{' '}
                  {hostMetrics.load_avg_15m?.toFixed(2) ?? '-'}
                </div>
              ) : null}
            </>
          ) : (
            <span className="text-xs text-(--fi-text-muted)">Host metrics unavailable.</span>
          )}
        </section>

        <section
          aria-label="Active incidents"
          className="fi-card flex flex-col gap-3 p-4 lg:col-span-6"
        >
          <div className="flex items-center justify-between gap-2">
            <h2 className="fi-section-title">Active Incidents ({incidentItems.length})</h2>
            <ActionButton intent="secondary" size="sm" onClick={onOpenIncidents}>
              Open Incident Center
            </ActionButton>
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
                  onClick={() =>
                    onSelectIncident ? onSelectIncident(inc.incident_id) : onOpenIncidents()
                  }
                  className="fi-row-item"
                  style={{ borderLeftColor: SEVERITY_CSS_VARS[inc.severity].color }}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <SeverityBadge severity={inc.severity} />
                      <span className="fi-break text-xs font-semibold text-(--fi-text-primary)">
                        {inc.title}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 text-xs text-(--fi-text-muted)">
                      <Badge variant="default">{DOMAIN_META[inc.domain].label}</Badge>
                      <span className="font-mono tabular-nums">{inc.occurrence_count}x</span>
                    </div>
                  </div>
                  <span className="fi-break text-xs text-(--fi-text-secondary)">
                    {inc.explanation}
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
