import type { ReactNode } from 'react'
import { ActionButton } from './ActionButton'

export interface FilterSelectOption {
  value: string
  label: string
}

export interface FilterSelectField {
  id: string
  label: string
  value: string
  options: readonly FilterSelectOption[]
  onChange: (value: string) => void
}

export interface FilterBarProps {
  ariaLabel: string
  selects: readonly FilterSelectField[]
  searchValue?: string
  searchPlaceholder?: string
  onSearchChange?: (value: string) => void
  hasActiveFilters?: boolean
  onReset?: () => void
  trailing?: ReactNode
}

export function FilterBar({
  ariaLabel,
  selects,
  searchValue,
  searchPlaceholder = 'Search...',
  onSearchChange,
  hasActiveFilters = false,
  onReset,
  trailing,
}: FilterBarProps) {
  return (
    <div
      role="search"
      aria-label={ariaLabel}
      className="fi-card-inset flex flex-wrap items-end gap-3 p-3"
    >
      {selects.map((sel) => (
        <label key={sel.id} htmlFor={sel.id} className="flex flex-col gap-1 text-xs">
          <span className="text-[11px] font-medium text-(--fi-text-muted)">{sel.label}</span>
          <select
            id={sel.id}
            value={sel.value}
            onChange={(e) => sel.onChange(e.target.value)}
            className="fi-control"
          >
            {sel.options.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </label>
      ))}

      {onSearchChange !== undefined ? (
        <label
          htmlFor={`${ariaLabel}-search`}
          className="flex min-w-[180px] flex-1 flex-col gap-1 text-xs"
        >
          <span className="text-[11px] font-medium text-(--fi-text-muted)">Search</span>
          <input
            id={`${ariaLabel}-search`}
            type="search"
            value={searchValue ?? ''}
            placeholder={searchPlaceholder}
            onChange={(e) => onSearchChange(e.target.value)}
            className="fi-control w-full"
          />
        </label>
      ) : null}

      {hasActiveFilters && onReset ? (
        <ActionButton intent="quiet" onClick={onReset}>
          Reset Filters
        </ActionButton>
      ) : null}

      {trailing}
    </div>
  )
}
