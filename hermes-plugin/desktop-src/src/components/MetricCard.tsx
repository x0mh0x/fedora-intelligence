import type { ReactNode } from 'react'

export interface MetricCardProps {
  label: string
  value: string
  subtext?: string | null
  badge?: ReactNode
  mono?: boolean
}

export function MetricCard({ label, value, subtext, badge, mono = false }: MetricCardProps) {
  return (
    <div className="flex flex-col gap-1 rounded-lg border border-(--ui-border) p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-(--ui-text-tertiary)">{label}</span>
        {badge ?? null}
      </div>
      <span
        className={`text-sm font-semibold tabular-nums text-(--ui-text-primary) ${mono ? 'font-mono' : ''}`.trim()}
      >
        {value}
      </span>
      {subtext ? <span className="text-xs text-(--ui-text-secondary)">{subtext}</span> : null}
    </div>
  )
}
