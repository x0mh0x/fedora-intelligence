import { StatusDot } from '@hermes/plugin-sdk'
import type { HealthSeverity } from '../api/types'

export interface SeverityMeta {
  label: string
  tone: 'good' | 'warn' | 'bad' | 'muted'
  ariaLabel: string
  pillClass: string
}

const SEVERITY_META: Record<HealthSeverity, SeverityMeta> = {
  healthy: {
    label: 'Healthy',
    tone: 'good',
    ariaLabel: 'Health severity: Healthy',
    pillClass: 'fi-pill-healthy',
  },
  info: {
    label: 'Info',
    tone: 'muted',
    ariaLabel: 'Health severity: Informational',
    pillClass: 'fi-pill-info',
  },
  attention: {
    label: 'Attention',
    tone: 'warn',
    ariaLabel: 'Health severity: Attention',
    pillClass: 'fi-pill-attention',
  },
  warning: {
    label: 'Warning',
    tone: 'warn',
    ariaLabel: 'Health severity: Warning',
    pillClass: 'fi-pill-warning',
  },
  critical: {
    label: 'Critical',
    tone: 'bad',
    ariaLabel: 'Health severity: Critical',
    pillClass: 'fi-pill-critical',
  },
  unknown: {
    label: 'Unknown',
    tone: 'muted',
    ariaLabel: 'Health severity: Unknown',
    pillClass: 'fi-pill-unknown',
  },
}

export function getSeverityMeta(severity: HealthSeverity): SeverityMeta {
  return SEVERITY_META[severity]
}

export interface SeverityBadgeProps {
  severity: HealthSeverity
  className?: string
}

export function SeverityBadge({ severity, className = '' }: SeverityBadgeProps) {
  const meta = getSeverityMeta(severity)
  return (
    <span
      role="status"
      aria-label={meta.ariaLabel}
      data-fi-severity={severity}
      className={`fi-pill ${meta.pillClass} ${className}`.trim()}
    >
      <StatusDot tone={meta.tone} />
      <span>{meta.label}</span>
    </span>
  )
}
