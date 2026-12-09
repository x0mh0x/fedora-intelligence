export interface ProgressBarProps {
  value: number
  label: string
  valueText?: string
  thresholdStart?: number | null
  thresholdEnd?: number | null
  tone?: 'accent' | 'healthy' | 'attention' | 'warning' | 'critical'
  className?: string
}

export function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0
  return Math.max(0, Math.min(100, value))
}

const TONE_FILL: Record<NonNullable<ProgressBarProps['tone']>, string> = {
  accent: 'var(--fi-accent)',
  healthy: 'var(--fi-healthy)',
  attention: 'var(--fi-attention)',
  warning: 'var(--fi-warning)',
  critical: 'var(--fi-critical)',
}

export function ProgressBar({
  value,
  label,
  valueText,
  thresholdStart,
  thresholdEnd,
  tone = 'accent',
  className = '',
}: ProgressBarProps) {
  const pct = clampPercent(value)
  const hasRange =
    typeof thresholdStart === 'number' &&
    typeof thresholdEnd === 'number' &&
    thresholdEnd >= thresholdStart

  const rangeStart = hasRange ? clampPercent(thresholdStart) : 0
  const rangeWidth = hasRange ? clampPercent(thresholdEnd) - rangeStart : 0

  return (
    <div className={`flex flex-col gap-1.5 ${className}`.trim()}>
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="font-medium text-(--fi-text-secondary)">{label}</span>
        <span className="font-mono tabular-nums text-(--fi-text-primary)">
          {valueText ?? `${pct.toFixed(1)}%`}
        </span>
      </div>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(pct)}
        className="fi-progress-track"
      >
        {hasRange ? (
          <div
            aria-hidden="true"
            className="absolute inset-y-0"
            style={{
              left: `${rangeStart}%`,
              width: `${rangeWidth}%`,
              background: 'var(--fi-healthy-soft)',
              borderLeft: '1.5px solid var(--fi-healthy)',
              borderRight: '1.5px solid var(--fi-healthy)',
            }}
          />
        ) : null}
        <div
          className="fi-progress-fill"
          style={{ width: `${pct}%`, background: TONE_FILL[tone] }}
        />
      </div>
    </div>
  )
}
