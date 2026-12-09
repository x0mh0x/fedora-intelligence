import { Button } from '@hermes/plugin-sdk'
import type { ReactNode } from 'react'

export interface DetailDrawerProps {
  title: string
  subtitle?: string | null
  badges?: ReactNode
  onClose: () => void
  children: ReactNode
}

/**
 * Keyboard-accessible read-only detail panel consistent with Hermes Desktop `--ui-*` tokens.
 */
export function DetailDrawer({ title, subtitle, badges, onClose, children }: DetailDrawerProps) {
  return (
    <aside
      role="region"
      aria-label={`Details: ${title}`}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          onClose()
        }
      }}
      className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-(--ui-border) pb-3">
        <div className="flex flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-semibold text-(--ui-text-primary)">{title}</h3>
            {badges}
          </div>
          {subtitle ? <span className="font-mono text-xs text-(--ui-text-tertiary)">{subtitle}</span> : null}
        </div>
        <Button variant="default" onClick={onClose}>
          Close
        </Button>
      </div>
      <div className="flex flex-col gap-3">{children}</div>
    </aside>
  )
}
