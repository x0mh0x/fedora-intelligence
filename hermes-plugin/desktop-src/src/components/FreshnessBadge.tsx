import { StatusDot } from '@hermes/plugin-sdk'
import { UiIcon } from '../design/icons'

export function formatAgeSeconds(ageSeconds: number | null | undefined): string {
  if (ageSeconds === null || ageSeconds === undefined || !Number.isFinite(ageSeconds) || ageSeconds < 0) {
    return 'Unknown age'
  }
  if (ageSeconds < 5) return 'Just now'
  if (ageSeconds < 60) return `${Math.round(ageSeconds)}s ago`
  if (ageSeconds < 3600) {
    const mins = Math.floor(ageSeconds / 60)
    const secs = Math.round(ageSeconds % 60)
    return secs > 0 && mins < 10 ? `${mins}m ${secs}s ago` : `${mins}m ago`
  }
  const hours = Math.floor(ageSeconds / 3600)
  return `${hours}h ago`
}

export function computeTimestampAgeSeconds(
  isoTimestamp: string | null | undefined,
  nowMs: number = Date.now()
): number | null {
  if (!isoTimestamp) return null
  const parsed = Date.parse(isoTimestamp)
  if (Number.isNaN(parsed)) return null
  return Math.max(0, (nowMs - parsed) / 1000)
}

export interface FreshnessBadgeProps {
  stale?: boolean | null
  ageSeconds?: number | null
  timestamp?: string | null
  nowMs?: number
  className?: string
}

export function FreshnessBadge({
  stale,
  ageSeconds,
  timestamp,
  nowMs,
  className = '',
}: FreshnessBadgeProps) {
  const resolvedAge =
    ageSeconds !== undefined && ageSeconds !== null
      ? ageSeconds
      : computeTimestampAgeSeconds(timestamp, nowMs)

  const hasFreshness = stale !== null && stale !== undefined
  const isStale = stale === true
  const tone: 'good' | 'warn' | 'muted' = !hasFreshness ? 'muted' : isStale ? 'warn' : 'good'
  const stateLabel = !hasFreshness ? 'Unknown freshness' : isStale ? 'Stale' : 'Fresh'
  const ageText = resolvedAge !== null ? formatAgeSeconds(resolvedAge) : null

  return (
    <span
      aria-label={ageText ? `${stateLabel}, updated ${ageText}` : stateLabel}
      className={`inline-flex items-center gap-1.5 text-xs tabular-nums text-(--fi-text-secondary) ${className}`.trim()}
    >
      <StatusDot tone={tone} />
      <UiIcon name="clock" size={12} className="text-(--fi-text-muted)" />
      <span>{ageText ? `${stateLabel} · ${ageText}` : stateLabel}</span>
    </span>
  )
}
