import { Button, StatusDot } from '@hermes/plugin-sdk'

export type StateBannerKind =
  | 'loading'
  | 'error'
  | 'daemon_offline'
  | 'stale'
  | 'permission_limited'
  | 'empty'

interface BannerStyleMeta {
  tone: 'good' | 'warn' | 'bad' | 'muted'
  role: 'status' | 'alert'
  defaultTitle: string
}

const BANNER_META: Record<StateBannerKind, BannerStyleMeta> = {
  loading: {
    tone: 'muted',
    role: 'status',
    defaultTitle: 'Loading Fedora Intelligence telemetry...',
  },
  error: {
    tone: 'bad',
    role: 'alert',
    defaultTitle: 'Unable to load telemetry',
  },
  daemon_offline: {
    tone: 'bad',
    role: 'alert',
    defaultTitle: 'Fedora Intelligence daemon is offline',
  },
  stale: {
    tone: 'warn',
    role: 'status',
    defaultTitle: 'Telemetry may be stale',
  },
  permission_limited: {
    tone: 'muted',
    role: 'status',
    defaultTitle: 'Visibility limited by unprivileged permissions',
  },
  empty: {
    tone: 'good',
    role: 'status',
    defaultTitle: 'Nothing to report',
  },
}

export interface StateBannerProps {
  kind: StateBannerKind
  title?: string
  message?: string
  actionLabel?: string
  onAction?: () => void
  className?: string
}

export function StateBanner({
  kind,
  title,
  message,
  actionLabel,
  onAction,
  className = '',
}: StateBannerProps) {
  const meta = BANNER_META[kind]
  const heading = title ?? meta.defaultTitle

  return (
    <div
      role={meta.role}
      className={`flex items-start justify-between gap-4 rounded-lg border border-(--ui-border) p-4 ${className}`.trim()}
    >
      <div className="flex flex-col gap-1">
        <div className="flex items-center gap-2 text-xs font-medium text-(--ui-text-primary)">
          <StatusDot tone={meta.tone} />
          <span>{heading}</span>
        </div>
        {message ? <p className="text-xs text-(--ui-text-secondary)">{message}</p> : null}
      </div>
      {actionLabel && onAction ? (
        <Button variant="default" onClick={onAction}>
          {actionLabel}
        </Button>
      ) : null}
    </div>
  )
}
