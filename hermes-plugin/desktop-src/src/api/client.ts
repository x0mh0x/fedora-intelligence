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
  ALL_SEVERITIES,
  ApiClientError,
  type ActiveIncidentsFilter,
  type CapabilitiesFreshnessResponse,
  type DomainHealthResponse,
  type DomainName,
  type IncidentDetailResponse,
  type IncidentHistoryFilter,
  type IncidentsResponse,
  type JournalProbeResponse,
  type ObservationDetailResponse,
  type ObservationsFilter,
  type ObservationsResponse,
  type OverviewResponse,
  type PingResponse,
  type SystemHealthAssessment,
} from './types'
import {
  classifyRestError,
  parseCapabilitiesFreshnessResponse,
  parseDomainHealthResponse,
  parseIncidentDetailResponse,
  parseIncidentsResponse,
  parseJournalProbeResponse,
  parseObservationDetailResponse,
  parseObservationsResponse,
  parseOverviewResponse,
  parsePingResponse,
  parseSystemHealthAssessment,
} from './validation'

export const ALLOWED_READ_ONLY_ENDPOINTS = [
  '/ping',
  '/daemon/health/system',
  '/daemon/overview',
  '/daemon/capabilities',
  '/daemon/capabilities/freshness',
  '/daemon/incidents',
  '/daemon/incidents/history',
  '/daemon/observations',
  '/daemon/probes/journal',
] as const

const DOMAIN_SET = new Set<string>(ALL_DOMAINS)
const SEVERITY_SET = new Set<string>(ALL_SEVERITIES)
const INCIDENT_STATUS_SET = new Set<string>(['active', 'acknowledged', 'resolved'])
const SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,96}$/

export function isValidResourceId(id: string): boolean {
  return SAFE_ID_RE.test(id) && !id.includes('..')
}

export function isAllowedReadOnlyPath(path: string): boolean {
  if (!path.startsWith('/') || path.includes('..') || path.includes('://')) {
    return false
  }
  const qIndex = path.indexOf('?')
  const basePath = qIndex === -1 ? path : path.slice(0, qIndex)
  const queryStr = qIndex === -1 ? '' : path.slice(qIndex + 1)

  if ((ALLOWED_READ_ONLY_ENDPOINTS as readonly string[]).includes(basePath)) {
    if (queryStr.length > 0) {
      const params = new URLSearchParams(queryStr)
      if (basePath === '/daemon/observations') {
        const domain = params.get('domain')
        if (domain !== null && !DOMAIN_SET.has(domain)) return false
        const feature = params.get('feature')
        if (feature !== null && (feature.length === 0 || feature.length > 128)) return false
      } else if (basePath === '/daemon/incidents' || basePath === '/daemon/incidents/history') {
        const domain = params.get('domain')
        if (domain !== null && !DOMAIN_SET.has(domain)) return false
        const severity = params.get('severity')
        if (severity !== null && !SEVERITY_SET.has(severity)) return false
        const status = params.get('status')
        if (status !== null) {
          if (basePath !== '/daemon/incidents/history' || !INCIDENT_STATUS_SET.has(status)) {
            return false
          }
        }
      }
    }
    return true
  }

  if (basePath.startsWith('/daemon/health/domains/')) {
    if (queryStr.length > 0) return false
    const domain = basePath.slice('/daemon/health/domains/'.length)
    return DOMAIN_SET.has(domain)
  }

  if (basePath.startsWith('/daemon/incidents/')) {
    if (queryStr.length > 0) return false
    const id = basePath.slice('/daemon/incidents/'.length)
    return isValidResourceId(id)
  }

  if (basePath.startsWith('/daemon/observations/')) {
    if (queryStr.length > 0) return false
    const id = basePath.slice('/daemon/observations/'.length)
    return isValidResourceId(id)
  }

  return false
}

export interface FedoraIntelligenceApiClient {
  getPing(): Promise<PingResponse>
  getSystemHealth(): Promise<SystemHealthAssessment>
  getDomainHealth(domain: DomainName): Promise<DomainHealthResponse>
  getDomainObservations(domain: DomainName, limit?: number): Promise<ObservationsResponse>
  getObservations(filter?: ObservationsFilter): Promise<ObservationsResponse>
  getObservationDetail(observationId: string): Promise<ObservationDetailResponse>
  getOverview(): Promise<OverviewResponse>
  getCapabilitiesFreshness(): Promise<CapabilitiesFreshnessResponse>
  getActiveIncidents(limitOrFilter?: number | ActiveIncidentsFilter): Promise<IncidentsResponse>
  getIncidentHistory(filter?: IncidentHistoryFilter): Promise<IncidentsResponse>
  getIncidentDetail(incidentId: string): Promise<IncidentDetailResponse>
  getJournalProbe(): Promise<JournalProbeResponse>
}

function clampLimit(val: number | undefined, fallback: number, max: number): number {
  const n = typeof val === 'number' && Number.isFinite(val) ? val : fallback
  return Math.max(1, Math.min(max, Math.floor(n)))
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
      const safeLimit = clampLimit(limit, 100, 500)
      return getValidated(
        `/daemon/observations?domain=${domain}&limit=${safeLimit}`,
        parseObservationsResponse
      )
    },
    getObservations: (filter = {}) => {
      const params = new URLSearchParams()
      if (filter.domain !== undefined) {
        if (!DOMAIN_SET.has(filter.domain)) {
          return Promise.reject(
            new ApiClientError('bad_request', `Unsupported domain: ${String(filter.domain)}`, '/daemon/observations', 400)
          )
        }
        params.set('domain', filter.domain)
      }
      const trimmedFeature = filter.feature?.trim()
      if (trimmedFeature) {
        if (trimmedFeature.length > 128) {
          return Promise.reject(
            new ApiClientError('bad_request', 'Feature filter exceeds 128 characters', '/daemon/observations', 400)
          )
        }
        params.set('feature', trimmedFeature)
      }
      params.set('limit', String(clampLimit(filter.limit, 100, 500)))
      return getValidated(`/daemon/observations?${params.toString()}`, parseObservationsResponse)
    },
    getObservationDetail: (observationId) => {
      if (!isValidResourceId(observationId)) {
        return Promise.reject(
          new ApiClientError('bad_request', 'Invalid observation identifier', '/daemon/observations/{id}', 400)
        )
      }
      return getValidated(`/daemon/observations/${observationId}`, parseObservationDetailResponse)
    },
    getOverview: () => getValidated('/daemon/overview', parseOverviewResponse),
    getCapabilitiesFreshness: () =>
      getValidated('/daemon/capabilities/freshness', parseCapabilitiesFreshnessResponse),
    getActiveIncidents: (limitOrFilter = 10) => {
      const filter: ActiveIncidentsFilter =
        typeof limitOrFilter === 'number' ? { limit: limitOrFilter } : limitOrFilter
      const params = new URLSearchParams()
      if (filter.domain !== undefined) {
        if (!DOMAIN_SET.has(filter.domain)) {
          return Promise.reject(
            new ApiClientError('bad_request', `Unsupported domain: ${String(filter.domain)}`, '/daemon/incidents', 400)
          )
        }
        params.set('domain', filter.domain)
      }
      if (filter.severity !== undefined) {
        if (!SEVERITY_SET.has(filter.severity)) {
          return Promise.reject(
            new ApiClientError('bad_request', `Unsupported severity: ${String(filter.severity)}`, '/daemon/incidents', 400)
          )
        }
        params.set('severity', filter.severity)
      }
      params.set('limit', String(clampLimit(filter.limit, 50, 200)))
      return getValidated(`/daemon/incidents?${params.toString()}`, parseIncidentsResponse)
    },
    getIncidentHistory: (filter = {}) => {
      const params = new URLSearchParams()
      if (filter.domain !== undefined) {
        if (!DOMAIN_SET.has(filter.domain)) {
          return Promise.reject(
            new ApiClientError('bad_request', `Unsupported domain: ${String(filter.domain)}`, '/daemon/incidents/history', 400)
          )
        }
        params.set('domain', filter.domain)
      }
      if (filter.status !== undefined) {
        if (!INCIDENT_STATUS_SET.has(filter.status)) {
          return Promise.reject(
            new ApiClientError('bad_request', `Unsupported status: ${String(filter.status)}`, '/daemon/incidents/history', 400)
          )
        }
        params.set('status', filter.status)
      }
      if (filter.severity !== undefined) {
        if (!SEVERITY_SET.has(filter.severity)) {
          return Promise.reject(
            new ApiClientError('bad_request', `Unsupported severity: ${String(filter.severity)}`, '/daemon/incidents/history', 400)
          )
        }
        params.set('severity', filter.severity)
      }
      params.set('limit', String(clampLimit(filter.limit, 50, 200)))
      return getValidated(`/daemon/incidents/history?${params.toString()}`, parseIncidentsResponse)
    },
    getIncidentDetail: (incidentId) => {
      if (!isValidResourceId(incidentId)) {
        return Promise.reject(
          new ApiClientError('bad_request', 'Invalid incident identifier', '/daemon/incidents/{id}', 400)
        )
      }
      return getValidated(`/daemon/incidents/${incidentId}`, parseIncidentDetailResponse)
    },
    getJournalProbe: () => getValidated('/daemon/probes/journal', parseJournalProbeResponse),
  }
}
