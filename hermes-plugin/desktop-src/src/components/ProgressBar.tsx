export interface ProgressBarProps {
  value: number
  label: string
  valueText?: string
  thresholdStart?: number | null
  thresholdEnd?: number | null
  className?: string
}

export function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0
  return Math.max(0, Math.min(100, value))
}

export function ProgressBar({
  value,
  label,
  valueText,
  thresholdStart,
  thresholdEnd,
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
    <div className={`flex flex-col gap-1 ${className}`.trim()}>
      <div className="flex items-center justify-between gap-2 text-xs">
        <span className="text-(--ui-text-secondary)">{label}</span>
        <span className="font-mono tabular-nums text-(--ui-text-primary)">
          {valueText ?? `${pct.toFixed(1)}%`}
        </span>
      </div>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={Math.round(pct)}
        className="relative h-2 w-full overflow-hidden rounded-full border border-(--ui-border)"
      >
        {hasRange ? (
          <div
            aria-hidden="true"
            className="absolute inset-y-0 opacity-25 bg-(--ui-text-secondary)"
            style={{ left: `${rangeStart}%`, width: `${rangeWidth}%` }}
          />
        ) : null}
        <div
          className="h-full rounded-full bg-(--ui-text-primary) opacity-75"
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  )
}
