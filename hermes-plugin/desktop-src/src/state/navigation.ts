/**
 * Plugin-scoped reactive navigation and live-heartbeat state via `@hermes/plugin-sdk` `atom`.
 * Reset cleanly inside `ctx.onDispose()` on plugin unload/reload.
 */

import { atom } from '@hermes/plugin-sdk'
import type { DomainName } from '../api/types'

export type NavigationTab = 'overview' | 'domains' | 'incidents' | 'observations' | 'collectors'

export interface TabDefinition {
  id: NavigationTab
  label: string
  description: string
}

export const NAV_TABS: readonly TabDefinition[] = [
  {
    id: 'overview',
    label: 'Overview',
    description: 'System health summary across all six Fedora intelligence domains',
  },
  {
    id: 'domains',
    label: 'Domains',
    description: 'Dedicated Hardware, Power, Storage, Network, Security, and Services explorers',
  },
  {
    id: 'incidents',
    label: 'Incidents',
    description: 'Active and historical correlated incidents with backend provenance',
  },
  {
    id: 'observations',
    label: 'Observations',
    description: 'Normalized read-only telemetry records with availability and freshness context',
  },
  {
    id: 'collectors',
    label: 'Collectors',
    description: 'Collector availability, cadence, freshness, and permission boundaries',
  },
] as const

export interface LiveEventState {
  socketCount: number
  eventBusCount: number
  lastSeq: number | null
  lastTimestamp: string | null
  lastSource: 'none' | 'socket' | 'event-bus'
}

export const INITIAL_LIVE_STATE: LiveEventState = {
  socketCount: 0,
  eventBusCount: 0,
  lastSeq: null,
  lastTimestamp: null,
  lastSource: 'none',
}

export const $activeTab = atom<NavigationTab>('overview')
export const $selectedDomain = atom<DomainName>('hardware')
export const $selectedIncidentId = atom<string | null>(null)
export const $selectedObservationId = atom<string | null>(null)
export const $selectedCollector = atom<string | null>(null)
export const $observationDomainFilter = atom<DomainName | 'all'>('all')
export const $liveState = atom<LiveEventState>(INITIAL_LIVE_STATE)

export function setActiveTab(tab: NavigationTab): void {
  $activeTab.set(tab)
}

export function openDomain(domain: DomainName): void {
  $selectedDomain.set(domain)
  $activeTab.set('domains')
}

export function openIncidentDetail(incidentId: string): void {
  $selectedIncidentId.set(incidentId)
  $activeTab.set('incidents')
}

export function openObservationDetail(observationId: string, domain?: DomainName): void {
  $selectedObservationId.set(observationId)
  if (domain) {
    $observationDomainFilter.set(domain)
  }
  $activeTab.set('observations')
}

export function openCollectorDetail(collectorName: string): void {
  $selectedCollector.set(collectorName)
  $activeTab.set('collectors')
}

export function recordLiveTick(
  source: 'socket' | 'event-bus',
  payload: { seq?: unknown; timestamp?: unknown } | null | undefined
): void {
  const current = $liveState.get()
  $liveState.set({
    socketCount: current.socketCount + (source === 'socket' ? 1 : 0),
    eventBusCount: current.eventBusCount + (source === 'event-bus' ? 1 : 0),
    lastSeq: typeof payload?.seq === 'number' ? payload.seq : current.lastSeq,
    lastTimestamp: typeof payload?.timestamp === 'string' ? payload.timestamp : current.lastTimestamp,
    lastSource: source,
  })
}

export function resetPluginState(): void {
  $activeTab.set('overview')
  $selectedDomain.set('hardware')
  $selectedIncidentId.set(null)
  $selectedObservationId.set(null)
  $selectedCollector.set(null)
  $observationDomainFilter.set('all')
  $liveState.set(INITIAL_LIVE_STATE)
}
