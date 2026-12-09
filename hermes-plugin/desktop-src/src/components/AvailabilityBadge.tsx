import { StatusDot } from '@hermes/plugin-sdk'
import type { AvailabilityState } from '../api/types'

export interface AvailabilityMeta {
  label: string
  tone: 'good' | 'warn' | 'bad' | 'muted'
  description: string
}

const AVAILABILITY_META: Record<AvailabilityState, AvailabilityMeta> = {
  available: {
    label: 'Available',
    tone: 'good',
    description: 'Telemetry source is accessible and reporting data.',
  },
  degraded: {
    label: 'Degraded',
    tone: 'warn',
    description: 'Partial telemetry available; some optional sources are unavailable.',
  },
  unavailable: {
    label: 'Unavailable',
    tone: 'bad',
    description: 'Telemetry source could not be read.',
  },
  permission_limited: {
    label: 'Permission-Limited',
    tone: 'muted',
    description: 'Restricted under unprivileged execution; unavailable counts are never zero.',
  },
  not_detected: {
    label: 'Not Detected',
    tone: 'muted',
    description: 'Hardware or feature is not present on this machine.',
  },
  unsupported: {
    label: 'Unsupported',
    tone: 'muted',
    description: 'Interface is not supported on this platform.',
  },
  dependency_missing: {
    label: 'Dependency Missing',
    tone: 'warn',
    description: 'Optional host library or service is not installed.',
  },
  temporarily_unavailable: {
    label: 'Temporarily Unavailable',
    tone: 'warn',
    description: 'Host service did not respond in time or is currently offline.',
  },
  disabled_by_policy: {
    label: 'Disabled by Policy',
    tone: 'muted',
    description: 'Intentionally disabled by security policy.',
  },
  unknown: {
    label: 'Unknown',
    tone: 'muted',
    description: 'Availability has not been determined yet.',
  },
}

export function getAvailabilityMeta(state: AvailabilityState): AvailabilityMeta {
  return AVAILABILITY_META[state]
}

export interface AvailabilityBadgeProps {
  availability: AvailabilityState
  reason?: string | null
  className?: string
}

export function AvailabilityBadge({ availability, reason, className = '' }: AvailabilityBadgeProps) {
  const meta = getAvailabilityMeta(availability)
  return (
    <span
      title={reason ?? meta.description}
      aria-label={`Availability: ${meta.label}`}
      className={`inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs text-(--ui-text-secondary) ${className}`.trim()}
    >
      <StatusDot tone={meta.tone} />
      <span>{meta.label}</span>
    </span>
  )
}
