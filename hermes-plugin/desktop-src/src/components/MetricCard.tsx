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
    <div className="fi-card-inset flex flex-col gap-1.5 p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium tracking-wide text-(--fi-text-muted)">
          {label}
        </span>
        {badge}
      </div>
      <span
        className={`fi-break text-sm font-semibold tabular-nums text-(--fi-text-primary) ${
          mono ? 'font-mono text-xs' : ''
        }`.trim()}
      >
        {value}
      </span>
      {subtext ? (
        <span className="fi-break text-xs leading-snug text-(--fi-text-secondary)">{subtext}</span>
      ) : null}
    </div>
  )
}
