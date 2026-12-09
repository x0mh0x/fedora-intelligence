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
  ALL_DOMAINS,
  ApiClientError,
  type CapabilitiesFreshnessResponse,
  type DomainHealthResponse,
  type DomainName,
  type IncidentsResponse,
  type JournalProbeResponse,
  type ObservationsResponse,
  type OverviewResponse,
  type PingResponse,
  type SystemHealthAssessment,
} from './types'
import {
  classifyRestError,
  parseCapabilitiesFreshnessResponse,
  parseDomainHealthResponse,
  parseIncidentsResponse,
  parseJournalProbeResponse,
  parseObservationsResponse,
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
  '/daemon/observations',
  '/daemon/probes/journal',
] as const

const DOMAIN_SET = new Set<string>(ALL_DOMAINS)

export function isAllowedReadOnlyPath(path: string): boolean {
  if (!path.startsWith('/') || path.includes('..') || path.includes('://')) {
    return false
  }
  const qIndex = path.indexOf('?')
  const basePath = qIndex === -1 ? path : path.slice(0, qIndex)
  const queryStr = qIndex === -1 ? '' : path.slice(qIndex + 1)

  if ((ALLOWED_READ_ONLY_ENDPOINTS as readonly string[]).includes(basePath)) {
    if (basePath === '/daemon/observations' && queryStr.length > 0) {
      const params = new URLSearchParams(queryStr)
      const domain = params.get('domain')
      if (domain !== null && !DOMAIN_SET.has(domain)) {
        return false
      }
    }
    return true
  }
  if (basePath.startsWith('/daemon/health/domains/')) {
    const domain = basePath.slice('/daemon/health/domains/'.length)
    return DOMAIN_SET.has(domain)
  }
  return false
}

export interface FedoraIntelligenceApiClient {
  getPing(): Promise<PingResponse>
  getSystemHealth(): Promise<SystemHealthAssessment>
  getDomainHealth(domain: DomainName): Promise<DomainHealthResponse>
  getDomainObservations(domain: DomainName, limit?: number): Promise<ObservationsResponse>
  getOverview(): Promise<OverviewResponse>
  getCapabilitiesFreshness(): Promise<CapabilitiesFreshnessResponse>
  getActiveIncidents(limit?: number): Promise<IncidentsResponse>
  getJournalProbe(): Promise<JournalProbeResponse>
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
    getDomainHealth: (domain) => {
      if (!DOMAIN_SET.has(domain)) {
        return Promise.reject(
          new ApiClientError('bad_request', `Unsupported domain: ${String(domain)}`, '/daemon/health/domains', 400)
        )
      }
      return getValidated(`/daemon/health/domains/${domain}`, parseDomainHealthResponse)
    },
    getDomainObservations: (domain, limit = 100) => {
      if (!DOMAIN_SET.has(domain)) {
        return Promise.reject(
          new ApiClientError('bad_request', `Unsupported domain: ${String(domain)}`, '/daemon/observations', 400)
        )
      }
      const safeLimit = Math.max(1, Math.min(500, Math.floor(limit)))
      return getValidated(
        `/daemon/observations?domain=${domain}&limit=${safeLimit}`,
        parseObservationsResponse
      )
    },
    getOverview: () => getValidated('/daemon/overview', parseOverviewResponse),
    getCapabilitiesFreshness: () =>
      getValidated('/daemon/capabilities/freshness', parseCapabilitiesFreshnessResponse),
    getActiveIncidents: (limit = 10) => {
      const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)))
      return getValidated(`/daemon/incidents?limit=${safeLimit}`, parseIncidentsResponse)
    },
    getJournalProbe: () => getValidated('/daemon/probes/journal', parseJournalProbeResponse),
  }
}
