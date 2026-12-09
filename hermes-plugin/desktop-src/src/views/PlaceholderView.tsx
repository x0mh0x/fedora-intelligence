import { Badge } from '@hermes/plugin-sdk'
import type { DomainName } from '../api/types'
import { ActionButton } from '../components/ActionButton'
import type { NavigationTab } from '../state/navigation'

interface PlaceholderMeta {
  title: string
  milestone: string
  description: string
  endpointHint: string
}

const PLACEHOLDERS: Record<Exclude<NavigationTab, 'overview'>, PlaceholderMeta> = {
  domains: {
    title: 'Domain Explorer',
    milestone: 'Scheduled for M1-D2',
    description:
      'Dedicated read-only panels for Hardware, Power, Storage, Network, Security, and Services will render live observations and domain-specific context here.',
    endpointHint: 'GET /daemon/health/domains/{domain} · GET /daemon/observations?domain={domain}',
  },
  incidents: {
    title: 'Incident Center',
    milestone: 'Scheduled for M1-D3',
    description:
      'Active incidents, resolved incident history, correlation keys, and linked observation provenance will be inspected here.',
    endpointHint: 'GET /daemon/incidents · GET /daemon/incidents/history · GET /daemon/incidents/{id}',
  },
  observations: {
    title: 'Observation Explorer',
    milestone: 'Scheduled for M1-D3',
    description:
      'Filterable read-only normalized telemetry explorer across all six domains with explicit availability, confidence, and freshness metadata.',
    endpointHint: 'GET /daemon/observations · GET /daemon/observations/{id}',
  },
  collectors: {
    title: 'Collectors & Freshness',
    milestone: 'Scheduled for M1-D3',
    description:
      'Independent availability vs. freshness monitoring across all nine collectors, scheduler cadences, durations, and permission boundaries.',
    endpointHint: 'GET /daemon/capabilities/freshness · GET /daemon/probes/journal',
  },
}

export interface PlaceholderViewProps {
  tab: Exclude<NavigationTab, 'overview'>
  selectedDomain?: DomainName
  onBackToOverview: () => void
}

export function PlaceholderView({
  tab,
  selectedDomain,
  onBackToOverview,
}: PlaceholderViewProps) {
  const meta = PLACEHOLDERS[tab]

  return (
    <section
      aria-label={meta.title}
      className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2 className="text-sm font-semibold text-(--ui-text-primary)">{meta.title}</h2>
          <Badge variant="default">{meta.milestone}</Badge>
          {tab === 'domains' && selectedDomain ? (
            <Badge variant="default">Selected: {selectedDomain}</Badge>
          ) : null}
        </div>
        <ActionButton intent="quiet" size="sm" onClick={onBackToOverview}>
          Back to Overview
        </ActionButton>
      </div>
      <p className="text-xs text-(--ui-text-secondary)">{meta.description}</p>
      <p className="font-mono text-xs text-(--ui-text-tertiary)">
        Backend APIs ready (M1-C4): {meta.endpointHint}
      </p>
    </section>
  )
}
