import { StatusDot } from '@hermes/plugin-sdk'
import type { HealthSeverity } from '../api/types'

export interface SeverityMeta {
  label: string
  tone: 'good' | 'warn' | 'bad' | 'muted'
  ariaLabel: string
}

const SEVERITY_META: Record<HealthSeverity, SeverityMeta> = {
  healthy: { label: 'Healthy', tone: 'good', ariaLabel: 'Health severity: Healthy' },
  info: { label: 'Info', tone: 'muted', ariaLabel: 'Health severity: Informational' },
  attention: { label: 'Attention', tone: 'warn', ariaLabel: 'Health severity: Attention' },
  warning: { label: 'Warning', tone: 'warn', ariaLabel: 'Health severity: Warning' },
  critical: { label: 'Critical', tone: 'bad', ariaLabel: 'Health severity: Critical' },
  unknown: { label: 'Unknown', tone: 'muted', ariaLabel: 'Health severity: Unknown' },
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
      className={`inline-flex items-center gap-1.5 rounded-md border border-(--ui-border) px-2 py-0.5 text-xs font-medium text-(--ui-text-primary) ${className}`.trim()}
    >
      <StatusDot tone={meta.tone} />
      <span>{meta.label}</span>
    </span>
  )
}
