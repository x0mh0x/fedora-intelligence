import type { ReactNode } from 'react'
import { UiIcon } from '../design/icons'
import { ActionButton } from './ActionButton'

export interface DetailDrawerProps {
  title: string
  subtitle?: string | null
  badges?: ReactNode
  onClose: () => void
  children: ReactNode
}

/**
 * Keyboard-accessible elevated read-only detail inspector panel.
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
      className="fi-drawer flex flex-col gap-3.5 p-4"
    >
      <div
        className="flex flex-wrap items-start justify-between gap-2 pb-3"
        style={{ borderBottom: '1px solid var(--fi-border-subtle)' }}
      >
        <div className="flex min-w-0 flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="fi-break text-sm font-semibold text-(--fi-text-primary)">{title}</h3>
            {badges}
          </div>
          {subtitle ? (
            <span className="fi-break font-mono text-[11px] text-(--fi-text-muted)">
              {subtitle}
            </span>
          ) : null}
        </div>
        <ActionButton intent="quiet" size="sm" onClick={onClose}>
          <UiIcon name="close" size={12} />
          <span>Close</span>
        </ActionButton>
      </div>
      <div className="flex min-w-0 flex-col gap-3">{children}</div>
    </aside>
  )
}
