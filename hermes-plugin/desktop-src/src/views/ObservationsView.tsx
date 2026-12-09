import { Button, type PluginContext } from '@hermes/plugin-sdk'
import { useMemo, useState } from 'react'
import { useObservationDetailQuery, useObservationsQuery } from '../api/queries'
import {
  ALL_DOMAINS,
  ALL_FEATURE_AVAILABILITIES,
  ApiClientError,
  type DomainName,
  type FeatureAvailability,
  type IncidentRecord,
  type NormalizedObservation,
  type SystemHealthAssessment,
} from '../api/types'
import { FilterBar, type FilterSelectField } from '../components/FilterBar'
import { MetricCard } from '../components/MetricCard'
import { ObservationDetail } from '../components/ObservationDetail'
import { ObservationTable } from '../components/ObservationTable'
import { StateBanner } from '../components/StateBanner'
import {
  DOMAIN_META,
  type DerivedFreshnessState,
  deriveFreshnessPresentation,
  formatFeatureName,
  summarizeObservationValue,
} from '../components/formatters'

export interface ObservationsViewProps {
  ctx: PluginContext
  systemHealth: SystemHealthAssessment | undefined
  activeIncidents: readonly IncidentRecord[]
  domainFilter: DomainName | 'all'
  selectedObservationId: string | null
  onDomainFilterChange: (domain: DomainName | 'all') => void
  onSelectObservation: (observationId: string | null) => void
  onOpenDomain: (domain: DomainName) => void
  onOpenIncident: (incidentId: string) => void
}

const OBSERVATION_LIMITS = [50, 100, 200, 500] as const

export function filterObservationsClientSide(
  items: readonly NormalizedObservation[],
  availability: FeatureAvailability | 'all',
  freshness: DerivedFreshnessState | 'all',
  searchText: string
): NormalizedObservation[] {
  const q = searchText.trim().toLowerCase()
  return items.filter((obs) => {
    if (availability !== 'all' && obs.availability !== availability) {
      return false
    }
    if (freshness !== 'all' && deriveFreshnessPresentation(obs.freshness).state !== freshness) {
      return false
    }
    if (q) {
      const summary = summarizeObservationValue(obs).toLowerCase()
      const label = formatFeatureName(obs.feature).toLowerCase()
      const hit =
        obs.feature.toLowerCase().includes(q) ||
        label.includes(q) ||
        obs.source_collector.toLowerCase().includes(q) ||
        obs.provenance.toLowerCase().includes(q) ||
        obs.observation_id.toLowerCase().includes(q) ||
        (obs.correlation_key?.toLowerCase().includes(q) ?? false) ||
        summary.includes(q)
      if (!hit) return false
    }
    return true
  })
}

export function ObservationsView({
  ctx,
  systemHealth,
  activeIncidents,
  domainFilter,
  selectedObservationId,
  onDomainFilterChange,
  onSelectObservation,
  onOpenDomain,
  onOpenIncident,
}: ObservationsViewProps) {
  const [featureFilter, setFeatureFilter] = useState<string>('')
  const [availabilityFilter, setAvailabilityFilter] = useState<FeatureAvailability | 'all'>('all')
  const [freshnessFilter, setFreshnessFilter] = useState<DerivedFreshnessState | 'all'>('all')
  const [limit, setLimit] = useState<number>(100)
  const [searchText, setSearchText] = useState<string>('')

  const obsQuery = useObservationsQuery(
    ctx,
    {
      domain: domainFilter === 'all' ? undefined : domainFilter,
      feature: featureFilter.trim() || undefined,
      limit,
    },
    true
  )

  const detailQuery = useObservationDetailQuery(
    ctx,
    selectedObservationId,
    selectedObservationId !== null
  )

  const rawItems = obsQuery.data?.items ?? []
  const filteredItems = useMemo(
    () => filterObservationsClientSide(rawItems, availabilityFilter, freshnessFilter, searchText),
    [rawItems, availabilityFilter, freshnessFilter, searchText]
  )

  const permissionLimitedCount = useMemo(
    () => rawItems.filter((o) => o.availability === 'permission_limited').length,
    [rawItems]
  )
  const staleCount = useMemo(
    () => rawItems.filter((o) => o.freshness.stale).length,
    [rawItems]
  )

  const cachedSelected = useMemo(
    () =>
      selectedObservationId
        ? rawItems.find((o) => o.observation_id === selectedObservationId) ?? null
        : null,
    [selectedObservationId, rawItems]
  )
  const resolvedObservation = detailQuery.data?.observation ?? cachedSelected

  const relatedIncidents = useMemo(() => {
    if (!resolvedObservation) return []
    return activeIncidents.filter(
      (inc) =>
        inc.observation_ids.includes(resolvedObservation.observation_id) ||
        (resolvedObservation.correlation_key !== null &&
          inc.correlation_key === resolvedObservation.correlation_key)
    )
  }, [resolvedObservation, activeIncidents])

  const selects: FilterSelectField[] = [
    {
      id: 'fi-obs-domain',
      label: 'Domain (Server)',
      value: domainFilter,
      options: [
        { value: 'all', label: 'All domains' },
        ...ALL_DOMAINS.map((d) => ({ value: d, label: DOMAIN_META[d].label })),
      ],
      onChange: (v) => onDomainFilterChange(v === 'all' ? 'all' : (v as DomainName)),
    },
    {
      id: 'fi-obs-availability',
      label: 'Availability',
      value: availabilityFilter,
      options: [
        { value: 'all', label: 'All states' },
        ...ALL_FEATURE_AVAILABILITIES.map((a) => ({
          value: a,
          label: a.replaceAll('_', ' '),
        })),
      ],
      onChange: (v) => setAvailabilityFilter(v === 'all' ? 'all' : (v as FeatureAvailability)),
    },
    {
      id: 'fi-obs-freshness',
      label: 'Freshness',
      value: freshnessFilter,
      options: [
        { value: 'all', label: 'All freshness' },
        { value: 'fresh', label: 'Fresh' },
        { value: 'aging', label: 'Aging (UI)' },
        { value: 'stale', label: 'Stale' },
        { value: 'unavailable', label: 'Unavailable' },
        { value: 'unknown', label: 'Unknown' },
      ],
      onChange: (v) => setFreshnessFilter(v === 'all' ? 'all' : (v as DerivedFreshnessState)),
    },
    {
      id: 'fi-obs-limit',
      label: 'Limit',
      value: String(limit),
      options: OBSERVATION_LIMITS.map((n) => ({ value: String(n), label: `${n} max` })),
      onChange: (v) => setLimit(Number(v) || 100),
    },
  ]

  const hasActiveFilters =
    domainFilter !== 'all' ||
    featureFilter.trim().length > 0 ||
    availabilityFilter !== 'all' ||
    freshnessFilter !== 'all' ||
    searchText.trim().length > 0

  const handleReset = () => {
    onDomainFilterChange('all')
    setFeatureFilter('')
    setAvailabilityFilter('all')
    setFreshnessFilter('all')
    setSearchText('')
  }

  const handleRefresh = () => {
    void obsQuery.refetch()
    if (selectedObservationId) {
      void detailQuery.refetch()
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Header & Summary */}
      <section
        aria-label="Observation explorer overview"
        className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-col gap-0.5">
            <h2 className="text-sm font-semibold text-(--ui-text-primary)">
              Observation Explorer
            </h2>
            <p className="text-xs text-(--ui-text-secondary)">
              Normalized read-only telemetry across all six domains. Missing, null, and
              permission-limited values are preserved honestly and never coerced to zero.
            </p>
          </div>
          <Button variant="default" onClick={handleRefresh}>
            Refresh Observations
          </Button>
        </div>

        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricCard
            label="Matching"
            value={String(filteredItems.length)}
            subtext={`of ${rawItems.length} returned`}
          />
          <MetricCard label="Permission-Limited" value={String(permissionLimitedCount)} />
          <MetricCard label="Stale" value={String(staleCount)} />
          <MetricCard label="Bounded Limit" value={`${limit} max`} mono />
        </div>
      </section>

      {/* Filter Bar + Exact Feature Server Filter */}
      <FilterBar
        ariaLabel="Filter observations"
        selects={selects}
        searchValue={searchText}
        searchPlaceholder="Search feature, collector, provenance, value..."
        onSearchChange={setSearchText}
        hasActiveFilters={hasActiveFilters}
        onReset={handleReset}
        trailing={
          <label htmlFor="fi-obs-feature" className="flex min-w-[160px] flex-col gap-1 text-xs">
            <span className="text-(--ui-text-tertiary)">Exact Feature (Server)</span>
            <input
              id="fi-obs-feature"
              type="text"
              maxLength={128}
              value={featureFilter}
              placeholder="e.g. battery_charge"
              onChange={(e) => setFeatureFilter(e.target.value)}
              className="rounded-md border border-(--ui-border) bg-transparent px-2.5 py-1 font-mono text-xs text-(--ui-text-primary) placeholder:text-(--ui-text-tertiary) focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-(--ui-text-primary)"
            />
          </label>
        }
      />

      {obsQuery.error ? (
        <StateBanner
          kind={
            obsQuery.error instanceof ApiClientError && obsQuery.error.kind === 'daemon_offline'
              ? 'daemon_offline'
              : 'error'
          }
          title={
            obsQuery.error instanceof ApiClientError && obsQuery.error.kind === 'daemon_offline'
              ? 'Fedora Intelligence daemon is unreachable'
              : 'Failed loading observations'
          }
          message={obsQuery.error instanceof Error ? obsQuery.error.message : String(obsQuery.error)}
          actionLabel="Retry"
          onAction={handleRefresh}
        />
      ) : null}

      {/* Observation List & On-Demand Detail Panel */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <section
          aria-label="Normalized observation results"
          className={`flex flex-col gap-2.5 ${selectedObservationId ? 'lg:col-span-7' : 'lg:col-span-12'}`}
        >
          {obsQuery.isPending && !obsQuery.data ? (
            <StateBanner
              kind="loading"
              title="Loading normalized observations..."
              message="Querying bounded read-only observations from fi-daemon."
            />
          ) : filteredItems.length === 0 ? (
            <StateBanner
              kind="empty"
              title="No observations match current filters"
              message={
                rawItems.length === 0
                  ? 'No observations were returned for the selected server domain/feature filter.'
                  : 'Relax availability, freshness, or text filters to inspect other observations.'
              }
            />
          ) : (
            <ObservationTable
              observations={filteredItems}
              selectedObservationId={selectedObservationId}
              onSelect={(id) => onSelectObservation(id === selectedObservationId ? null : id)}
            />
          )}
        </section>

        {selectedObservationId ? (
          <div className="lg:col-span-5">
            <ObservationDetail
              observationId={selectedObservationId}
              observation={resolvedObservation}
              domainAssessment={
                resolvedObservation
                  ? systemHealth?.domains[resolvedObservation.domain] ?? null
                  : null
              }
              relatedIncidents={relatedIncidents}
              isLoading={detailQuery.isPending}
              error={detailQuery.error}
              onClose={() => onSelectObservation(null)}
              onOpenDomain={onOpenDomain}
              onOpenIncident={onOpenIncident}
            />
          </div>
        ) : null}
      </div>
    </div>
  )
}
