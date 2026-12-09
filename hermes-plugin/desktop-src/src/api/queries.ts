/**
 * Shared React Query hooks using verified `@hermes/plugin-sdk` `useQuery`.
 *
 * Performance guarantees:
 * - Domain polling intervals strictly respect M1-C4 backend collection tiers:
 *   Hardware 15s, Power 30s, Services 30s, Network 60s, Security 60s, Storage 300s.
 * - M1-D3 explorer intervals strictly respect maximum polling guidance:
 *   Active incidents 30s, Incident history 120s, Observations 60s, Collector freshness 30s.
 * - Individual detail queries (incident detail, observation detail) are strictly on-demand
 *   (`refetchInterval: false`).
 * - Inactive views pass `enabled = false` so hidden tabs never poll.
 * - `retry: false` prevents retry storms when the daemon is offline.
 */

import { useQuery, type PluginContext, type QueryResult } from '@hermes/plugin-sdk'
import { useMemo } from 'react'
import { createApiClient } from './client'
import type {
  ActiveIncidentsFilter,
  CapabilitiesFreshnessResponse,
  DomainHealthResponse,
  DomainName,
  IncidentDetailResponse,
  IncidentHistoryFilter,
  IncidentsResponse,
  JournalProbeResponse,
  ObservationDetailResponse,
  ObservationsFilter,
  ObservationsResponse,
  OverviewResponse,
  PingResponse,
  SystemHealthAssessment,
} from './types'

export const POLL_INTERVAL_MS = 30_000
export const STALE_TIME_MS = 15_000
export const INCIDENTS_POLL_INTERVAL_MS = 30_000
export const INCIDENT_HISTORY_POLL_INTERVAL_MS = 120_000
export const OBSERVATIONS_POLL_INTERVAL_MS = 60_000
export const COLLECTORS_POLL_INTERVAL_MS = 30_000
export const JOURNAL_POLL_INTERVAL_MS = 300_000

export const DOMAIN_POLL_INTERVAL_MS: Record<DomainName, number> = {
  hardware: 15_000,
  power: 30_000,
  storage: 300_000,
  network: 60_000,
  security: 60_000,
  services: 30_000,
}

export function queryKeys(source: string) {
  return {
    ping: [source, 'fi-ping'] as const,
    systemHealth: [source, 'fi-system-health'] as const,
    domainHealth: (domain: DomainName) => [source, 'fi-domain-health', domain] as const,
    domainObservations: (domain: DomainName, limit: number) =>
      [source, 'fi-domain-observations', domain, limit] as const,
    observations: (domain: string, feature: string, limit: number) =>
      [source, 'fi-observations', domain, feature, limit] as const,
    observationDetail: (observationId: string) =>
      [source, 'fi-observation-detail', observationId] as const,
    overview: [source, 'fi-overview'] as const,
    capabilitiesFreshness: [source, 'fi-capabilities-freshness'] as const,
    activeIncidents: (limit: number, domain = 'all', severity = 'all') =>
      domain === 'all' && severity === 'all'
        ? ([source, 'fi-incidents-active', limit] as const)
        : ([source, 'fi-incidents-active', limit, domain, severity] as const),
    incidentHistory: (domain: string, status: string, severity: string, limit: number) =>
      [source, 'fi-incidents-history', domain, status, severity, limit] as const,
    incidentDetail: (incidentId: string) => [source, 'fi-incident-detail', incidentId] as const,
    journalProbe: [source, 'fi-journal-probe'] as const,
  }
}

export function useApiClient(ctx: PluginContext) {
  return useMemo(() => createApiClient(ctx.rest), [ctx.rest])
}

export function usePingQuery(ctx: PluginContext, enabled = true): QueryResult<PingResponse> {
  const api = useApiClient(ctx)
  return useQuery<PingResponse>({
    queryKey: queryKeys(ctx.source).ping,
    queryFn: () => api.getPing(),
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useSystemHealthQuery(
  ctx: PluginContext,
  enabled = true
): QueryResult<SystemHealthAssessment> {
  const api = useApiClient(ctx)
  return useQuery<SystemHealthAssessment>({
    queryKey: queryKeys(ctx.source).systemHealth,
    queryFn: () => api.getSystemHealth(),
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useDomainHealthQuery(
  ctx: PluginContext,
  domain: DomainName,
  enabled = true
): QueryResult<DomainHealthResponse> {
  const api = useApiClient(ctx)
  const interval = DOMAIN_POLL_INTERVAL_MS[domain]
  return useQuery<DomainHealthResponse>({
    queryKey: queryKeys(ctx.source).domainHealth(domain),
    queryFn: () => api.getDomainHealth(domain),
    refetchInterval: enabled ? interval : false,
    staleTime: Math.min(STALE_TIME_MS, interval),
    retry: false,
    enabled,
  })
}

export function useDomainObservationsQuery(
  ctx: PluginContext,
  domain: DomainName,
  limit = 100,
  enabled = true
): QueryResult<ObservationsResponse> {
  const api = useApiClient(ctx)
  const interval = DOMAIN_POLL_INTERVAL_MS[domain]
  return useQuery<ObservationsResponse>({
    queryKey: queryKeys(ctx.source).domainObservations(domain, limit),
    queryFn: () => api.getDomainObservations(domain, limit),
    refetchInterval: enabled ? interval : false,
    staleTime: Math.min(STALE_TIME_MS, interval),
    retry: false,
    enabled,
  })
}

export function useObservationsQuery(
  ctx: PluginContext,
  filter: ObservationsFilter,
  enabled = true
): QueryResult<ObservationsResponse> {
  const api = useApiClient(ctx)
  const domainKey = filter.domain ?? 'all'
  const featureKey = filter.feature?.trim() ?? ''
  const limit = filter.limit ?? 100
  return useQuery<ObservationsResponse>({
    queryKey: queryKeys(ctx.source).observations(domainKey, featureKey, limit),
    queryFn: () => api.getObservations({ ...filter, limit }),
    refetchInterval: enabled ? OBSERVATIONS_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useObservationDetailQuery(
  ctx: PluginContext,
  observationId: string | null,
  enabled = true
): QueryResult<ObservationDetailResponse> {
  const api = useApiClient(ctx)
  const isEnabled = enabled && observationId !== null && observationId.length > 0
  return useQuery<ObservationDetailResponse>({
    queryKey: queryKeys(ctx.source).observationDetail(observationId ?? ''),
    queryFn: () => api.getObservationDetail(observationId ?? ''),
    refetchInterval: false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled: isEnabled,
  })
}

export function useOverviewQuery(ctx: PluginContext, enabled = true): QueryResult<OverviewResponse> {
  const api = useApiClient(ctx)
  return useQuery<OverviewResponse>({
    queryKey: queryKeys(ctx.source).overview,
    queryFn: () => api.getOverview(),
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useCapabilitiesFreshnessQuery(
  ctx: PluginContext,
  enabled = true
): QueryResult<CapabilitiesFreshnessResponse> {
  const api = useApiClient(ctx)
  return useQuery<CapabilitiesFreshnessResponse>({
    queryKey: queryKeys(ctx.source).capabilitiesFreshness,
    queryFn: () => api.getCapabilitiesFreshness(),
    refetchInterval: enabled ? COLLECTORS_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useActiveIncidentsQuery(
  ctx: PluginContext,
  limitOrFilter: number | ActiveIncidentsFilter = 50,
  enabled = true
): QueryResult<IncidentsResponse> {
  const api = useApiClient(ctx)
  const filter: ActiveIncidentsFilter =
    typeof limitOrFilter === 'number' ? { limit: limitOrFilter } : limitOrFilter
  const limit = filter.limit ?? 50
  const domainKey = filter.domain ?? 'all'
  const severityKey = filter.severity ?? 'all'
  return useQuery<IncidentsResponse>({
    queryKey: queryKeys(ctx.source).activeIncidents(limit, domainKey, severityKey),
    queryFn: () => api.getActiveIncidents({ ...filter, limit }),
    refetchInterval: enabled ? INCIDENTS_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useIncidentHistoryQuery(
  ctx: PluginContext,
  filter: IncidentHistoryFilter,
  enabled = true
): QueryResult<IncidentsResponse> {
  const api = useApiClient(ctx)
  const domainKey = filter.domain ?? 'all'
  const statusKey = filter.status ?? 'all'
  const severityKey = filter.severity ?? 'all'
  const limit = filter.limit ?? 50
  return useQuery<IncidentsResponse>({
    queryKey: queryKeys(ctx.source).incidentHistory(domainKey, statusKey, severityKey, limit),
    queryFn: () => api.getIncidentHistory({ ...filter, limit }),
    refetchInterval: enabled ? INCIDENT_HISTORY_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useIncidentDetailQuery(
  ctx: PluginContext,
  incidentId: string | null,
  enabled = true
): QueryResult<IncidentDetailResponse> {
  const api = useApiClient(ctx)
  const isEnabled = enabled && incidentId !== null && incidentId.length > 0
  return useQuery<IncidentDetailResponse>({
    queryKey: queryKeys(ctx.source).incidentDetail(incidentId ?? ''),
    queryFn: () => api.getIncidentDetail(incidentId ?? ''),
    refetchInterval: false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled: isEnabled,
  })
}

export function useJournalProbeQuery(
  ctx: PluginContext,
  enabled = true
): QueryResult<JournalProbeResponse> {
  const api = useApiClient(ctx)
  return useQuery<JournalProbeResponse>({
    queryKey: queryKeys(ctx.source).journalProbe,
    queryFn: () => api.getJournalProbe(),
    refetchInterval: enabled ? JOURNAL_POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}
