import { Badge } from '@hermes/plugin-sdk'
import type { NormalizedObservation } from '../../api/types'
import { AvailabilityBadge } from '../../components/AvailabilityBadge'
import { MetricCard } from '../../components/MetricCard'
import { StateBanner } from '../../components/StateBanner'
import {
  asBoolVal,
  asNum,
  asObj,
  asStr,
  asStrList,
  filterObservationsByPrefix,
  findObservation,
} from '../../components/formatters'

export interface NetworkViewProps {
  observations: readonly NormalizedObservation[]
}

function classificationLabel(cls: string | null): string {
  switch (cls) {
    case 'known_expected_application':
      return 'Known Expected Application (Info)'
    case 'loopback_only':
      return 'Loopback Only'
    case 'permission_limited_listener':
      return 'Permission-Limited Attribution'
    case 'unidentified_listener':
      return 'Unidentified Listener'
    default:
      return 'Unknown'
  }
}

function listenerSortRank(cls: string | null): number {
  if (cls === 'known_expected_application') return 0
  if (cls === 'unidentified_listener') return 1
  if (cls === 'permission_limited_listener') return 2
  return 3
}

export function NetworkView({ observations }: NetworkViewProps) {
  const nmObs = findObservation(observations, 'network_connectivity')
  const dnsObs = findObservation(observations, 'dns_status')
  const fwObs = findObservation(observations, 'firewall_status')
  const listenerObs = filterObservationsByPrefix(observations, 'listener:')

  const nm = asObj(nmObs?.value)
  const dns = asObj(dnsObs?.value)
  const fw = asObj(fwObs?.value)

  if (observations.length === 0) {
    return (
      <StateBanner
        kind="empty"
        title="No network observations available"
        message="NetworkManager, DNS, FirewallD, and socket telemetry has not been reported yet."
      />
    )
  }

  const sortedListeners = [...listenerObs].sort((a, b) => {
    const ao = asObj(a.value)
    const bo = asObj(b.value)
    const rDiff = listenerSortRank(asStr(ao?.classification)) - listenerSortRank(asStr(bo?.classification))
    if (rDiff !== 0) return rDiff
    return (asNum(ao?.port) ?? 0) - (asNum(bo?.port) ?? 0)
  })

  return (
    <div className="flex flex-col gap-4">
      {/* Connectivity, DNS, and Firewall Summary */}
      <section aria-label="Connectivity, DNS, and Firewall posture" className="flex flex-col gap-2.5">
        <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
          Connectivity, DNS & Firewall
        </h3>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <MetricCard
            label="NetworkManager"
            value={asStr(nm?.state) ?? 'Unavailable'}
            subtext={
              nm
                ? `Connectivity: ${asStr(nm.connectivity) ?? 'unknown'} · Active connections: ${asNum(nm.active_connection_count) ?? '?'}${
                    asBoolVal(nm.tailscale_present) ? ' · Tailscale active' : ''
                  }`
                : nmObs?.availability_reason
            }
            badge={nmObs ? <AvailabilityBadge availability={nmObs.availability} /> : null}
          />
          <MetricCard
            label="DNS (systemd-resolved)"
            value={
              asBoolVal(dns?.service_available) === true
                ? `${asNum(dns?.server_count) ?? '?'} resolver(s)`
                : 'Unavailable'
            }
            subtext={
              dns
                ? `Search: ${asStrList(dns.search_domains).join(', ') || 'none'} · Stub: ${asStr(dns.stub_listener) ?? '?'} · DNSSEC: ${asStr(dns.dnssec) ?? '?'}`
                : dnsObs?.availability_reason
            }
            badge={dnsObs ? <AvailabilityBadge availability={dnsObs.availability} /> : null}
          />
          <MetricCard
            label="FirewallD"
            value={
              fwObs?.availability === 'permission_limited'
                ? 'Permission-Limited'
                : asBoolVal(fw?.running) === true
                  ? `Active (${asStr(fw?.default_zone) ?? 'default'})`
                  : asBoolVal(fw?.running) === false
                    ? 'Inactive'
                    : 'Unavailable'
            }
            subtext={
              fw
                ? `Active zones: ${asStrList(fw.active_zones).join(', ') || 'none'}`
                : fwObs?.availability_reason
            }
            badge={fwObs ? <AvailabilityBadge availability={fwObs.availability} /> : null}
          />
        </div>
      </section>

      {/* Listening Sockets with Strict Separation of Exposure Dimensions */}
      <section aria-label="Listening sockets and exposure context" className="flex flex-col gap-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Non-Loopback Listening Sockets ({sortedListeners.length})
          </h3>
          <span className="text-xs text-(--ui-text-tertiary)">
            External reachability is never verified by active scanning in M1
          </span>
        </div>

        {sortedListeners.length === 0 ? (
          <StateBanner
            kind="empty"
            title="No non-loopback listeners reported"
            message="No non-loopback TCP/UDP listening sockets were found in current observations."
          />
        ) : (
          <div className="flex flex-col gap-2">
            {sortedListeners.map((obs) => {
              const s = asObj(obs.value)
              if (!s) return null
              const proto = asStr(s.protocol) ?? '?'
              const bind = asStr(s.bind_address) ?? '?'
              const port = asNum(s.port)
              const cls = asStr(s.classification)
              const appLabel = asStr(s.application_label)
              const unit = asStr(s.unit_name)
              const proc = asStr(s.process_name)
              const uid = asNum(s.owner_uid)
              const attrAvail = asStr(s.attribution_availability)
              const fwPermits = asBoolVal(s.firewall_permits_port)
              const fwZones = asStrList(s.firewall_permitted_zones)
              const ifaces = asStrList(s.potential_interfaces)
              const notes = asStrList(s.notes)

              return (
                <div
                  key={obs.observation_id}
                  className="flex flex-col gap-1.5 rounded-lg border border-(--ui-border) p-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-(--ui-text-primary)">
                        {proto} {bind}:{port ?? '?'}
                      </span>
                      <Badge variant="default">{classificationLabel(cls)}</Badge>
                      {appLabel ? <Badge variant="default">{appLabel}</Badge> : null}
                    </div>
                    <span className="text-xs text-(--ui-text-tertiary)">
                      External reachability: Not verified
                    </span>
                  </div>

                  <div className="grid grid-cols-1 gap-1 text-xs text-(--ui-text-secondary) sm:grid-cols-3">
                    <span>
                      Process:{' '}
                      {attrAvail === 'available'
                        ? `${proc ?? 'unknown'}${unit ? ` (${unit})` : ''}`
                        : attrAvail === 'permission_limited'
                          ? `Permission-limited (UID ${uid ?? '?'})`
                          : 'Unattributed'}
                    </span>
                    <span>
                      Local Firewall:{' '}
                      {fwPermits === true
                        ? `Permitted (${fwZones.join(', ') || 'zone'})`
                        : fwPermits === false
                          ? 'Not permitted by active zones'
                          : 'Unknown'}
                    </span>
                    <span>
                      Potential Interfaces: {ifaces.length > 0 ? ifaces.join(', ') : 'None matched'}
                    </span>
                  </div>

                  {notes.length > 0 ? (
                    <p className="text-xs text-(--ui-text-tertiary)">{notes.join(' ')}</p>
                  ) : null}
                </div>
              )
            })}
          </div>
        )}
      </section>
    </div>
  )
}
