/**
 * Shared React Query hooks using verified `@hermes/plugin-sdk` `useQuery`.
 *
 * Performance guarantees:
 * - Domain polling intervals strictly respect M1-C4 backend collection tiers:
 *   Hardware 15s, Power 30s, Services 30s, Network 60s, Security 60s, Storage 300s.
 * - Overview & shell queries poll at a minimum 30-second cadence.
 * - Inactive views pass `enabled = false` so background tabs do not poll.
 * - `retry: false` prevents retry storms when the daemon is offline.
 */

import { useQuery, type PluginContext, type QueryResult } from '@hermes/plugin-sdk'
import { useMemo } from 'react'
import { createApiClient } from './client'
import type {
  CapabilitiesFreshnessResponse,
  DomainHealthResponse,
  DomainName,
  IncidentsResponse,
  JournalProbeResponse,
  ObservationsResponse,
  OverviewResponse,
  PingResponse,
  SystemHealthAssessment,
} from './types'

export const POLL_INTERVAL_MS = 30_000
export const STALE_TIME_MS = 15_000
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
    overview: [source, 'fi-overview'] as const,
    capabilitiesFreshness: [source, 'fi-capabilities-freshness'] as const,
    activeIncidents: (limit: number) => [source, 'fi-incidents-active', limit] as const,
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
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useActiveIncidentsQuery(
  ctx: PluginContext,
  limit = 10,
  enabled = true
): QueryResult<IncidentsResponse> {
  const api = useApiClient(ctx)
  return useQuery<IncidentsResponse>({
    queryKey: queryKeys(ctx.source).activeIncidents(limit),
    queryFn: () => api.getActiveIncidents(limit),
    refetchInterval: enabled ? POLL_INTERVAL_MS : false,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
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
