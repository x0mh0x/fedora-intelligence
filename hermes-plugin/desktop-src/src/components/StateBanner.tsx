import { StatusDot } from '@hermes/plugin-sdk'
import { UiIcon } from '../design/icons'
import { ActionButton } from './ActionButton'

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
      data-fi-banner={kind}
      className={`fi-banner fi-banner-${kind} ${className}`.trim()}
    >
      <div className="flex min-w-0 flex-col gap-1">
        <div className="flex items-center gap-2 text-xs font-semibold text-(--fi-text-primary)">
          {kind === 'permission_limited' ? (
            <UiIcon name="lock" size={13} className="text-(--fi-text-muted)" />
          ) : (
            <StatusDot tone={meta.tone} />
          )}
          <span className="fi-break">{heading}</span>
        </div>
        {message ? (
          <p className="fi-break text-xs leading-relaxed text-(--fi-text-secondary)">{message}</p>
        ) : null}
      </div>
      {actionLabel && onAction ? (
        <ActionButton
          intent={kind === 'error' || kind === 'daemon_offline' ? 'alert' : 'primary'}
          size="sm"
          onClick={onAction}
        >
          {actionLabel}
        </ActionButton>
      ) : null}
    </div>
  )
}
