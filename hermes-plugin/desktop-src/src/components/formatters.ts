/**
 * Pure domain formatting, safe extraction, and secret-redaction helpers.
 *
 * Guarantees:
 * - Missing, null, unavailable, or permission-limited values NEVER convert to 0.
 * - Unexpected secret-like keys are redacted before any structured display.
 */

import type { DomainName, NormalizedObservation } from '../api/types'

export interface DomainDisplayMeta {
  id: DomainName
  label: string
  glyph: string
  subtitle: string
  cadenceLabel: string
}

export const DOMAIN_META: Record<DomainName, DomainDisplayMeta> = {
  hardware: {
    id: 'hardware',
    label: 'Hardware',
    glyph: '⬡',
    subtitle: 'Processor scaling, thermal sensors, cooling fan, and graphics presence',
    cadenceLabel: '15s tier',
  },
  power: {
    id: 'power',
    label: 'Power',
    glyph: '⚡',
    subtitle: 'Battery charge, health wear, charge thresholds, and read-only power profile',
    cadenceLabel: '30s tier',
  },
  storage: {
    id: 'storage',
    label: 'Storage',
    glyph: '◫',
    subtitle: 'Filesystem capacity, UDisks2 NVMe SMART health, and snapshot visibility',
    cadenceLabel: '300s tier',
  },
  network: {
    id: 'network',
    label: 'Network',
    glyph: '◈',
    subtitle: 'Connectivity, DNS resolver, FirewallD posture, and listening socket exposure',
    cadenceLabel: '60s tier',
  },
  security: {
    id: 'security',
    label: 'Security',
    glyph: '⛨',
    subtitle: 'SELinux enforcement, audit/journal boundaries, and kernel security posture',
    cadenceLabel: '60s tier',
  },
  services: {
    id: 'services',
    label: 'Services',
    glyph: '⚙',
    subtitle: 'System and current-user systemd managers, failed units, and attribution limits',
    cadenceLabel: '30s tier',
  },
}

const SENSITIVE_KEY_RE = /(?:password|secret|token|psk|api_?key|credential|private_?key)/i

export function asObj(v: unknown): Record<string, unknown> | null {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null
}

export function asNum(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null
}

export function asStr(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null
}

export function asBoolVal(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null
}

export function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : []
}

export function asStrList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) {
    return 'Unavailable'
  }
  const gib = 1024 ** 3
  const tib = 1024 ** 4
  const mib = 1024 ** 2
  if (bytes >= tib) return `${(bytes / tib).toFixed(2)} TiB`
  if (bytes >= gib) return `${(bytes / gib).toFixed(1)} GiB`
  if (bytes >= mib) return `${(bytes / mib).toFixed(1)} MiB`
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KiB`
  return `${Math.round(bytes)} B`
}

export function formatUptime(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
    return 'Unavailable'
  }
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const mins = Math.floor((seconds % 3600) / 60)
  if (days > 0) return `${days}d ${hours}h`
  if (hours > 0) return `${hours}h ${mins}m`
  return `${mins}m`
}

export function formatTempC(val: unknown): string {
  const num = asNum(val)
  return num === null ? 'Unavailable' : `${num.toFixed(1)} °C`
}

export function formatPercent(val: unknown, digits = 1): string {
  const num = asNum(val)
  return num === null ? 'Unavailable' : `${num.toFixed(digits)}%`
}

export function formatMhz(val: unknown): string {
  const num = asNum(val)
  if (num === null) return 'Unavailable'
  if (num >= 1000) return `${(num / 1000).toFixed(2)} GHz`
  return `${Math.round(num)} MHz`
}

export function formatFeatureName(feature: string): string {
  if (feature.startsWith('mount_usage:')) {
    return `Mount ${feature.slice('mount_usage:'.length)}`
  }
  if (feature.startsWith('nvme_smart:')) {
    return `NVMe SMART · ${feature.slice('nvme_smart:'.length)}`
  }
  if (feature.startsWith('listener:')) {
    return `Listener ${feature.slice('listener:'.length)}`
  }
  if (feature.startsWith('systemd_manager:')) {
    const scope = feature.slice('systemd_manager:'.length)
    return scope === 'system' ? 'System Manager (systemd --system)' : 'User Manager (systemd --user)'
  }
  if (feature.startsWith('systemd_failed_unit:')) {
    return `Failed Unit · ${feature.slice('systemd_failed_unit:'.length)}`
  }
  return feature
    .replaceAll('_', ' ')
    .replaceAll(':', ' · ')
    .replace(/\b\w/g, (c) => c.toUpperCase())
}

export function redactSensitiveEntries(obj: Record<string, unknown>): Array<[string, string]> {
  const pairs: Array<[string, string]> = []
  for (const [key, val] of Object.entries(obj)) {
    if (SENSITIVE_KEY_RE.test(key)) {
      pairs.push([key, '[redacted]'])
      continue
    }
    if (val === null || val === undefined) {
      pairs.push([key, 'Unavailable'])
    } else if (typeof val === 'boolean') {
      pairs.push([key, val ? 'Yes' : 'No'])
    } else if (typeof val === 'number') {
      pairs.push([key, Number.isFinite(val) ? String(val) : 'Unavailable'])
    } else if (typeof val === 'string') {
      pairs.push([key, val])
    } else if (Array.isArray(val)) {
      pairs.push([key, val.length === 0 ? 'None' : `${val.length} item(s)`])
    } else {
      pairs.push([key, 'Structured record'])
    }
  }
  return pairs
}

export function summarizeObservationValue(obs: NormalizedObservation): string {
  if (obs.availability === 'permission_limited') {
    return 'Permission-limited (unavailable)'
  }
  if (obs.availability === 'not_detected') {
    return 'Not detected'
  }
  if (obs.availability === 'disabled_by_policy') {
    return 'Disabled by policy'
  }
  if (obs.availability !== 'available' && obs.value === null) {
    return `Unavailable (${obs.availability})`
  }
  if (obs.value === null || obs.value === undefined) {
    return 'Unavailable'
  }
  if (typeof obs.value === 'number') {
    if (obs.unit === 'celsius') return formatTempC(obs.value)
    if (obs.unit === 'percent') return formatPercent(obs.value)
    return obs.unit ? `${obs.value} ${obs.unit}` : String(obs.value)
  }
  if (typeof obs.value === 'boolean') {
    return obs.value ? 'Yes' : 'No'
  }
  if (typeof obs.value === 'string') {
    return obs.value
  }
  if (Array.isArray(obs.value)) {
    return `${obs.value.length} item(s)`
  }
  const obj = asObj(obs.value)
  if (!obj) return 'Unavailable'
  const entries = redactSensitiveEntries(obj).slice(0, 4)
  return entries.map(([k, v]) => `${k}: ${v}`).join(' · ')
}

export function findObservation(
  observations: readonly NormalizedObservation[],
  feature: string
): NormalizedObservation | undefined {
  return observations.find((o) => o.feature === feature)
}

export function filterObservationsByPrefix(
  observations: readonly NormalizedObservation[],
  prefix: string
): NormalizedObservation[] {
  return observations.filter((o) => o.feature.startsWith(prefix))
}
