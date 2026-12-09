import { Badge, Button } from '@hermes/plugin-sdk'
import type {
  CapabilityFreshnessItem,
  DomainHealthAssessment,
  DomainName,
} from '../api/types'
import { AvailabilityBadge } from './AvailabilityBadge'
import { FreshnessBadge } from './FreshnessBadge'
import { SeverityBadge } from './SeverityBadge'
import { DOMAIN_META } from './formatters'

export interface DomainHeaderProps {
  domain: DomainName
  assessment: DomainHealthAssessment | undefined
  collectorInfo: CapabilityFreshnessItem | undefined
  onBackToOverview: () => void
}

export function DomainHeader({
  domain,
  assessment,
  collectorInfo,
  onBackToOverview,
}: DomainHeaderProps) {
  const meta = DOMAIN_META[domain]
  const severity = assessment?.severity ?? 'unknown'
  const isStale = Boolean(assessment?.stale || collectorInfo?.freshness?.stale)
  const ageSeconds = collectorInfo?.freshness?.age_seconds ?? null
  const timestamp = assessment?.evaluated_at ?? collectorInfo?.freshness?.last_success_at ?? null
  const notes = assessment?.data_quality_notes ?? []
  const findings = assessment?.findings ?? []

  return (
    <div className="flex flex-col gap-3">
      <section
        aria-label={`${meta.label} domain summary`}
        className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4"
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-center gap-2">
              <span aria-hidden="true" className="text-sm text-(--ui-text-secondary)">
                {meta.glyph}
              </span>
              <h2 className="text-sm font-semibold text-(--ui-text-primary)">
                {meta.label} Intelligence
              </h2>
              <SeverityBadge severity={severity} />
              {collectorInfo ? (
                <AvailabilityBadge
                  availability={collectorInfo.capability.status}
                  reason={collectorInfo.capability.reason}
                />
              ) : null}
              <Badge variant="default">{meta.cadenceLabel}</Badge>
            </div>
            <p className="text-xs text-(--ui-text-tertiary)">{meta.subtitle}</p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <FreshnessBadge stale={assessment ? isStale : null} ageSeconds={ageSeconds} timestamp={timestamp} />
            <Button variant="default" onClick={onBackToOverview}>
              Back to Overview
            </Button>
          </div>
        </div>

        <p className="text-xs text-(--ui-text-primary)">
          {assessment?.summary ?? `Waiting for ${meta.label.toLowerCase()} domain health assessment.`}
        </p>

        {assessment ? (
          <div className="flex flex-wrap items-center gap-3 text-xs text-(--ui-text-tertiary)">
            <span>Confidence: {assessment.confidence}</span>
            <span>·</span>
            <span className="tabular-nums">Observations: {assessment.observation_count}</span>
            {collectorInfo?.freshness?.last_duration_ms !== null &&
            collectorInfo?.freshness?.last_duration_ms !== undefined ? (
              <>
                <span>·</span>
                <span className="font-mono tabular-nums">
                  Last collect: {collectorInfo.freshness.last_duration_ms.toFixed(0)}ms
                </span>
              </>
            ) : null}
          </div>
        ) : null}
      </section>

      {notes.length > 0 ? (
        <div
          role="status"
          aria-label="Data quality and visibility notes"
          className="flex flex-col gap-1 rounded-lg border border-(--ui-border) px-3.5 py-2.5 text-xs text-(--ui-text-secondary)"
        >
          <span className="font-medium text-(--ui-text-primary)">
            Data Quality & Visibility Notes
          </span>
          <ul className="flex flex-col gap-0.5 pl-4 list-disc">
            {notes.map((note, idx) => (
              <li key={idx}>{note}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {findings.length > 0 ? (
        <section
          aria-label={`${meta.label} health findings`}
          className="flex flex-col gap-2"
        >
          <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Evaluated Findings ({findings.length})
          </h3>
          <div className="flex flex-col gap-2">
            {findings.map((f) => (
              <div
                key={`${f.rule_id}-${f.fingerprint}`}
                className="flex flex-col gap-1 rounded-lg border border-(--ui-border) p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="text-xs font-medium text-(--ui-text-primary)">{f.title}</span>
                  </div>
                  <Badge variant="default">
                    {f.is_incident_candidate ? 'Incident candidate' : 'Informational context'}
                  </Badge>
                </div>
                <p className="text-xs text-(--ui-text-secondary)">{f.explanation}</p>
                <div className="flex flex-wrap items-center gap-2 font-mono text-xs text-(--ui-text-tertiary)">
                  <span>rule={f.rule_id}</span>
                  <span>·</span>
                  <span>source={f.provenance}</span>
                  <span>·</span>
                  <span>confidence={f.confidence}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}
    </div>
  )
}
