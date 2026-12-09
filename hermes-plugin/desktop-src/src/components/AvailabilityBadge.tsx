import { StatusDot } from '@hermes/plugin-sdk'
import type { AvailabilityState } from '../api/types'

export interface AvailabilityMeta {
  label: string
  tone: 'good' | 'warn' | 'bad' | 'muted'
  description: string
  pillClass: string
}

const AVAILABILITY_META: Record<AvailabilityState, AvailabilityMeta> = {
  available: {
    label: 'Available',
    tone: 'good',
    description: 'Telemetry source is accessible and reporting data.',
    pillClass: 'fi-pill-healthy',
  },
  degraded: {
    label: 'Degraded',
    tone: 'warn',
    description: 'Partial telemetry available; some optional sources are unavailable.',
    pillClass: 'fi-pill-attention',
  },
  unavailable: {
    label: 'Unavailable',
    tone: 'bad',
    description: 'Telemetry source could not be read.',
    pillClass: 'fi-pill-critical',
  },
  permission_limited: {
    label: 'Permission-Limited',
    tone: 'muted',
    description: 'Restricted under unprivileged execution; unavailable counts are never zero.',
    pillClass: 'fi-pill-unknown fi-pill-dashed',
  },
  not_detected: {
    label: 'Not Detected',
    tone: 'muted',
    description: 'Hardware or feature is not present on this machine.',
    pillClass: 'fi-pill-unknown fi-pill-dashed',
  },
  unsupported: {
    label: 'Unsupported',
    tone: 'muted',
    description: 'Interface is not supported on this platform.',
    pillClass: 'fi-pill-unknown fi-pill-dashed',
  },
  dependency_missing: {
    label: 'Dependency Missing',
    tone: 'warn',
    description: 'Optional host library or service is not installed.',
    pillClass: 'fi-pill-attention fi-pill-dashed',
  },
  temporarily_unavailable: {
    label: 'Temporarily Unavailable',
    tone: 'warn',
    description: 'Host service did not respond in time or is currently offline.',
    pillClass: 'fi-pill-warning',
  },
  disabled_by_policy: {
    label: 'Disabled by Policy',
    tone: 'muted',
    description: 'Intentionally disabled by security policy.',
    pillClass: 'fi-pill-info fi-pill-dashed',
  },
  unknown: {
    label: 'Unknown',
    tone: 'muted',
    description: 'Availability has not been determined yet.',
    pillClass: 'fi-pill-unknown fi-pill-dashed',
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
      data-fi-availability={availability}
      className={`fi-pill ${meta.pillClass} ${className}`.trim()}
    >
      <StatusDot tone={meta.tone} />
      <span>{meta.label}</span>
    </span>
  )
}
