import {
  ALL_DOMAINS,
  ALL_SEVERITIES,
  type DomainName,
  type HealthSeverity,
  type IncidentStatus,
} from '../api/types'
import { FilterBar, type FilterSelectField } from './FilterBar'
import { DOMAIN_META } from './formatters'

export type IncidentViewMode = 'active' | 'history'

export interface IncidentFiltersProps {
  mode: IncidentViewMode
  domain: DomainName | 'all'
  severity: HealthSeverity | 'all'
  status: IncidentStatus | 'all'
  limit: number
  searchText: string
  onModeChange: (mode: IncidentViewMode) => void
  onDomainChange: (domain: DomainName | 'all') => void
  onSeverityChange: (severity: HealthSeverity | 'all') => void
  onStatusChange: (status: IncidentStatus | 'all') => void
  onLimitChange: (limit: number) => void
  onSearchChange: (text: string) => void
  onReset: () => void
}

const INCIDENT_LIMITS = [25, 50, 100, 200] as const

export function IncidentFilters({
  mode,
  domain,
  severity,
  status,
  limit,
  searchText,
  onModeChange,
  onDomainChange,
  onSeverityChange,
  onStatusChange,
  onLimitChange,
  onSearchChange,
  onReset,
}: IncidentFiltersProps) {
  const selects: FilterSelectField[] = [
    {
      id: 'fi-inc-domain',
      label: 'Domain',
      value: domain,
      options: [
        { value: 'all', label: 'All domains' },
        ...ALL_DOMAINS.map((d) => ({ value: d, label: DOMAIN_META[d].label })),
      ],
      onChange: (v) => onDomainChange(v === 'all' ? 'all' : (v as DomainName)),
    },
    {
      id: 'fi-inc-severity',
      label: 'Severity',
      value: severity,
      options: [
        { value: 'all', label: 'All severities' },
        ...ALL_SEVERITIES.map((s) => ({
          value: s,
          label: s.charAt(0).toUpperCase() + s.slice(1),
        })),
      ],
      onChange: (v) => onSeverityChange(v === 'all' ? 'all' : (v as HealthSeverity)),
    },
  ]

  if (mode === 'history') {
    selects.push({
      id: 'fi-inc-status',
      label: 'Lifecycle Status',
      value: status,
      options: [
        { value: 'all', label: 'All statuses' },
        { value: 'active', label: 'Active' },
        { value: 'acknowledged', label: 'Acknowledged' },
        { value: 'resolved', label: 'Resolved' },
      ],
      onChange: (v) => onStatusChange(v === 'all' ? 'all' : (v as IncidentStatus)),
    })
  }

  selects.push({
    id: 'fi-inc-limit',
    label: 'Limit',
    value: String(limit),
    options: INCIDENT_LIMITS.map((n) => ({ value: String(n), label: `${n} max` })),
    onChange: (v) => onLimitChange(Number(v) || 50),
  })

  const hasActiveFilters =
    domain !== 'all' ||
    severity !== 'all' ||
    (mode === 'history' && status !== 'all') ||
    searchText.trim().length > 0

  return (
    <div className="flex flex-col gap-2.5">
      <div role="tablist" aria-label="Incident list scope" className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'active'}
          onClick={() => onModeChange('active')}
          className={`rounded-md border px-3 py-1 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${
            mode === 'active'
              ? 'border-(--ui-text-primary) text-(--ui-text-primary)'
              : 'border-(--ui-border) text-(--ui-text-secondary) hover:text-(--ui-text-primary)'
          }`}
        >
          Active Incidents
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'history'}
          onClick={() => onModeChange('history')}
          className={`rounded-md border px-3 py-1 text-xs font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary) ${
            mode === 'history'
              ? 'border-(--ui-text-primary) text-(--ui-text-primary)'
              : 'border-(--ui-border) text-(--ui-text-secondary) hover:text-(--ui-text-primary)'
          }`}
        >
          Incident History
        </button>
      </div>

      <FilterBar
        ariaLabel="Filter incidents"
        selects={selects}
        searchValue={searchText}
        searchPlaceholder="Filter title, rule, correlation, provenance..."
        onSearchChange={onSearchChange}
        hasActiveFilters={hasActiveFilters}
        onReset={onReset}
      />
    </div>
  )
}
