import { Button } from '@hermes/plugin-sdk'
import type { ReactNode } from 'react'

export type ActionButtonIntent = 'primary' | 'secondary' | 'quiet' | 'alert'
export type ActionButtonSize = 'sm' | 'md'

export interface ActionButtonProps {
  intent?: ActionButtonIntent
  size?: ActionButtonSize
  disabled?: boolean
  className?: string
  onClick?: () => void
  children: ReactNode
}

/**
 * Harmonized Fedora Intelligence button primitive wrapping Hermes SDK `Button`.
 *
 * Passes `variant="ghost"` to the host SDK so Hermes's saturated `bg-primary`
 * rectangular default CTA styling is never inherited, and applies plugin-scoped
 * `.fi-btn` + `.fi-btn-{intent}` styles cleanly without `!important`.
 */
export function ActionButton({
  intent = 'secondary',
  size = 'md',
  disabled = false,
  className = '',
  onClick,
  children,
}: ActionButtonProps) {
  const sizeClass = size === 'sm' ? 'fi-btn-sm' : ''
  return (
    <Button
      variant="ghost"
      disabled={disabled}
      onClick={onClick}
      className={`fi-btn fi-btn-${intent} ${sizeClass} ${className}`.trim()}
    >
      {children}
    </Button>
  )
}
