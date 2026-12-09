/**
 * Shared React Query hooks using verified `@hermes/plugin-sdk` `useQuery`.
 *
 * Performance guarantees:
 * - Minimum 30-second live polling interval (`POLL_INTERVAL_MS = 30_000`) to protect
 *   `fi-daemon`'s 15% CPUQuota and avoid redundant work.
 * - Shared query keys deduplicate requests across Shell and Overview views.
 * - `retry: false` prevents retry storms when the daemon is offline.
 */

import { useQuery, type PluginContext, type QueryResult } from '@hermes/plugin-sdk'
import { useMemo } from 'react'
import { createApiClient } from './client'
import type {
  CapabilitiesFreshnessResponse,
  IncidentsResponse,
  OverviewResponse,
  PingResponse,
  SystemHealthAssessment,
} from './types'

export const POLL_INTERVAL_MS = 30_000
export const STALE_TIME_MS = 15_000

export function queryKeys(source: string) {
  return {
    ping: [source, 'fi-ping'] as const,
    systemHealth: [source, 'fi-system-health'] as const,
    overview: [source, 'fi-overview'] as const,
    capabilitiesFreshness: [source, 'fi-capabilities-freshness'] as const,
    activeIncidents: (limit: number) => [source, 'fi-incidents-active', limit] as const,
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
    refetchInterval: POLL_INTERVAL_MS,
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
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}

export function useOverviewQuery(ctx: PluginContext, enabled = true): QueryResult<OverviewResponse> {
  const api = useApiClient(ctx)
  return useQuery<OverviewResponse>({
    queryKey: queryKeys(ctx.source).overview,
    queryFn: () => api.getOverview(),
    refetchInterval: POLL_INTERVAL_MS,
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
    refetchInterval: POLL_INTERVAL_MS,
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
    refetchInterval: POLL_INTERVAL_MS,
    staleTime: STALE_TIME_MS,
    retry: false,
    enabled,
  })
}
