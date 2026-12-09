import { Button } from '@hermes/plugin-sdk'
import type { ReactNode } from 'react'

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
      className="flex flex-wrap items-end gap-2.5 rounded-lg border border-(--ui-border) p-3"
    >
      {selects.map((sel) => (
        <label key={sel.id} htmlFor={sel.id} className="flex flex-col gap-1 text-xs">
          <span className="text-(--ui-text-tertiary)">{sel.label}</span>
          <select
            id={sel.id}
            value={sel.value}
            onChange={(e) => sel.onChange(e.target.value)}
            className="rounded-md border border-(--ui-border) bg-transparent px-2.5 py-1 text-xs text-(--ui-text-primary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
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
        <label htmlFor={`${ariaLabel}-search`} className="flex min-w-[180px] flex-1 flex-col gap-1 text-xs">
          <span className="text-(--ui-text-tertiary)">Search</span>
          <input
            id={`${ariaLabel}-search`}
            type="search"
            value={searchValue ?? ''}
            placeholder={searchPlaceholder}
            onChange={(e) => onSearchChange(e.target.value)}
            className="rounded-md border border-(--ui-border) bg-transparent px-2.5 py-1 text-xs text-(--ui-text-primary) placeholder:text-(--ui-text-tertiary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
          />
        </label>
      ) : null}

      {hasActiveFilters && onReset ? (
        <Button variant="default" onClick={onReset}>
          Reset Filters
        </Button>
      ) : null}

      {trailing}
    </div>
  )
}
