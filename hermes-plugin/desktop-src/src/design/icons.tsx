/**
 * Bespoke, crisp 1.5px-stroke inline SVG desktop icons (zero external dependencies).
 * Designed in a restrained GNOME Symbolic / Linear geometric vocabulary.
 */

import type { DomainName } from '../api/types'
import type { NavigationTab } from '../state/navigation'

interface SvgIconProps {
  size?: number
  className?: string
}

function SvgBase({
  size = 16,
  className = '',
  children,
}: SvgIconProps & { children: React.ReactNode }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      style={{ flexShrink: 0 }}
    >
      {children}
    </svg>
  )
}

export function FedoraEmblemIcon({ size = 18, className = '' }: SvgIconProps) {
  return (
    <SvgBase size={size} className={className}>
      <rect x="3" y="3" width="14" height="14" rx="4" />
      <path d="M8.5 13V8.2a2.2 2.2 0 0 1 4.4 0" />
      <path d="M6.8 10.2h4.2" />
      <circle cx="13.2" cy="12.8" r="1.1" fill="currentColor" stroke="none" />
    </SvgBase>
  )
}

export function DomainIcon({ domain, size = 16, className = '' }: SvgIconProps & { domain: DomainName }) {
  switch (domain) {
    case 'hardware':
      return (
        <SvgBase size={size} className={className}>
          <rect x="5" y="5" width="10" height="10" rx="2" />
          <rect x="8" y="8" width="4" height="4" rx="0.5" />
          <path d="M8 2.5V5M12 2.5V5M8 15v2.5M12 15v2.5M2.5 8H5M2.5 12H5M15 8h2.5M15 12h2.5" />
        </SvgBase>
      )
    case 'power':
      return (
        <SvgBase size={size} className={className}>
          <rect x="2.5" y="6" width="13" height="8" rx="2" />
          <path d="M17.5 8.5v3" />
          <path d="M9.6 8 7.8 10.2h2.4L8.6 12.2" />
        </SvgBase>
      )
    case 'storage':
      return (
        <SvgBase size={size} className={className}>
          <rect x="3" y="4" width="14" height="5" rx="1.5" />
          <rect x="3" y="11" width="14" height="5" rx="1.5" />
          <circle cx="6.2" cy="6.5" r="0.7" fill="currentColor" stroke="none" />
          <circle cx="6.2" cy="13.5" r="0.7" fill="currentColor" stroke="none" />
          <path d="M11.5 6.5h2.5M11.5 13.5h2.5" />
        </SvgBase>
      )
    case 'network':
      return (
        <SvgBase size={size} className={className}>
          <circle cx="10" cy="10" r="7" />
          <path d="M3.2 10h13.6" />
          <path d="M10 3a10.5 10.5 0 0 1 0 14M10 3a10.5 10.5 0 0 0 0 14" />
        </SvgBase>
      )
    case 'security':
      return (
        <SvgBase size={size} className={className}>
          <path d="M10 2.7 16 5.2v4.3c0 3.7-2.5 6.4-6 7.8-3.5-1.4-6-4.1-6-7.8V5.2L10 2.7Z" />
          <path d="m7.5 10 1.7 1.7 3.4-3.4" />
        </SvgBase>
      )
    case 'services':
      return (
        <SvgBase size={size} className={className}>
          <circle cx="6" cy="6" r="2.2" />
          <circle cx="14" cy="6" r="2.2" />
          <circle cx="10" cy="14" r="2.2" />
          <path d="M8.2 6h3.6M7.2 8l1.8 4M12.8 8l-1.8 4" />
        </SvgBase>
      )
  }
}

export function TabIcon({ tab, size = 14, className = '' }: SvgIconProps & { tab: NavigationTab }) {
  switch (tab) {
    case 'overview':
      return (
        <SvgBase size={size} className={className}>
          <rect x="3" y="3" width="6" height="6" rx="1.5" />
          <rect x="11" y="3" width="6" height="6" rx="1.5" />
          <rect x="3" y="11" width="6" height="6" rx="1.5" />
          <rect x="11" y="11" width="6" height="6" rx="1.5" />
        </SvgBase>
      )
    case 'domains':
      return (
        <SvgBase size={size} className={className}>
          <path d="M10 3 17 6.5 10 10 3 6.5 10 3Z" />
          <path d="M3 10.2 10 13.7 17 10.2" />
          <path d="M3 13.7 10 17.2 17 13.7" />
        </SvgBase>
      )
    case 'incidents':
      return (
        <SvgBase size={size} className={className}>
          <path d="M10 3.2 17 15.8H3L10 3.2Z" />
          <path d="M10 8.2v3.4" />
          <circle cx="10" cy="13.8" r="0.7" fill="currentColor" stroke="none" />
        </SvgBase>
      )
    case 'observations':
      return (
        <SvgBase size={size} className={className}>
          <path d="M2.5 10.5h3l2-5 3.5 9 2-4h4.5" />
        </SvgBase>
      )
    case 'collectors':
      return (
        <SvgBase size={size} className={className}>
          <circle cx="10" cy="10" r="6.8" />
          <path d="M10 6.2V10l2.8 1.8" />
        </SvgBase>
      )
  }
}

export type UiIconName = 'lock' | 'refresh' | 'chevron-right' | 'chevron-left' | 'clock' | 'activity' | 'close'

export function UiIcon({ name, size = 14, className = '' }: SvgIconProps & { name: UiIconName }) {
  switch (name) {
    case 'lock':
      return (
        <SvgBase size={size} className={className}>
          <rect x="4.5" y="9" width="11" height="7.5" rx="2" />
          <path d="M7 9V6.5a3 3 0 0 1 6 0V9" />
        </SvgBase>
      )
    case 'refresh':
      return (
        <SvgBase size={size} className={className}>
          <path d="M16 10a6 6 0 1 1-1.5-4" />
          <path d="M16 4v2.8h-2.8" />
        </SvgBase>
      )
    case 'chevron-right':
      return (
        <SvgBase size={size} className={className}>
          <path d="m7.5 5 5 5-5 5" />
        </SvgBase>
      )
    case 'chevron-left':
      return (
        <SvgBase size={size} className={className}>
          <path d="m12.5 5-5 5 5 5" />
        </SvgBase>
      )
    case 'clock':
      return (
        <SvgBase size={size} className={className}>
          <circle cx="10" cy="10" r="7" />
          <path d="M10 6.2V10l2.5 1.5" />
        </SvgBase>
      )
    case 'activity':
      return (
        <SvgBase size={size} className={className}>
          <path d="M2.5 10h3l2-4.5 3.5 9 2-4.5h4.5" />
        </SvgBase>
      )
    case 'close':
      return (
        <SvgBase size={size} className={className}>
          <path d="m5.5 5.5 9 9M14.5 5.5l-9 9" />
        </SvgBase>
      )
  }
}
