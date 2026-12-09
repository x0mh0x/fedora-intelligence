/**
 * Thin, strictly read-only API client wrapping Hermes SDK `ctx.rest(path)`.
 *
 * Security invariants:
 * - Zero raw fetch(), XMLHttpRequest, socket, or filesystem calls.
 * - Only explicitly allowlisted canonical M1-C4 GET proxy paths are permitted.
 * - Zero POST, PUT, PATCH, or DELETE calls exist anywhere in this client.
 */

import type { PluginContext } from '@hermes/plugin-sdk'
import {
  ApiClientError,
  type CapabilitiesFreshnessResponse,
  type IncidentsResponse,
  type OverviewResponse,
  type PingResponse,
  type SystemHealthAssessment,
} from './types'
import {
  classifyRestError,
  parseCapabilitiesFreshnessResponse,
  parseIncidentsResponse,
  parseOverviewResponse,
  parsePingResponse,
  parseSystemHealthAssessment,
} from './validation'

export const ALLOWED_READ_ONLY_ENDPOINTS = [
  '/ping',
  '/daemon/health/system',
  '/daemon/overview',
  '/daemon/capabilities/freshness',
  '/daemon/incidents',
] as const

export function isAllowedReadOnlyPath(path: string): boolean {
  if (!path.startsWith('/') || path.includes('..') || path.includes('://')) {
    return false
  }
  const basePath = path.split('?', 1)[0] ?? ''
  return (ALLOWED_READ_ONLY_ENDPOINTS as readonly string[]).includes(basePath)
}

export interface FedoraIntelligenceApiClient {
  getPing(): Promise<PingResponse>
  getSystemHealth(): Promise<SystemHealthAssessment>
  getOverview(): Promise<OverviewResponse>
  getCapabilitiesFreshness(): Promise<CapabilitiesFreshnessResponse>
  getActiveIncidents(limit?: number): Promise<IncidentsResponse>
}

export function createApiClient(rest: PluginContext['rest']): FedoraIntelligenceApiClient {
  async function getValidated<T>(path: string, parser: (raw: unknown, endpoint: string) => T): Promise<T> {
    if (!isAllowedReadOnlyPath(path)) {
      throw new ApiClientError(
        'bad_request',
        `Disallowed non-canonical API path: ${path}`,
        path,
        400
      )
    }
    try {
      const raw = await rest(path)
      return parser(raw, path)
    } catch (err) {
      throw classifyRestError(err, path)
    }
  }

  return {
    getPing: () => getValidated('/ping', parsePingResponse),
    getSystemHealth: () => getValidated('/daemon/health/system', parseSystemHealthAssessment),
    getOverview: () => getValidated('/daemon/overview', parseOverviewResponse),
    getCapabilitiesFreshness: () =>
      getValidated('/daemon/capabilities/freshness', parseCapabilitiesFreshnessResponse),
    getActiveIncidents: (limit = 10) => {
      const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)))
      return getValidated(`/daemon/incidents?limit=${safeLimit}`, parseIncidentsResponse)
    },
  }
}
