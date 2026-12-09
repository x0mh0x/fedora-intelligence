import { Badge, Button } from '@hermes/plugin-sdk'
import type { CapabilityFreshnessItem, DomainHealthAssessment, DomainName } from '../api/types'
import { DomainIcon, UiIcon } from '../design/icons'
import { SEVERITY_CSS_VARS } from '../design/tokens'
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
  const sevVars = SEVERITY_CSS_VARS[severity]
  const collectorStatus = collectorInfo?.capability.status ?? 'unknown'
  const isStale =
    assessment?.stale === true || collectorInfo?.freshness?.stale === true
      ? true
      : assessment || collectorInfo?.freshness
        ? false
        : null

  return (
    <div className="flex flex-col gap-3">
      <section
        aria-label={`${meta.label} domain health header`}
        className="fi-card flex flex-col gap-3.5 p-4"
        style={{ borderTop: `2px solid ${sevVars.color}` }}
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <span
              className="fi-icon-badge"
              style={{
                background: sevVars.soft,
                borderColor: sevVars.border,
                color: sevVars.text,
              }}
            >
              <DomainIcon domain={domain} size={16} />
            </span>
            <div className="flex flex-col gap-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-sm font-semibold text-(--fi-text-primary)">
                  {meta.label} Intelligence
                </h2>
                <SeverityBadge severity={severity} />
                <AvailabilityBadge
                  availability={collectorStatus}
                  reason={collectorInfo?.capability.reason}
                />
                <span className="fi-pill">{meta.cadenceLabel}</span>
              </div>
              <p className="text-xs text-(--fi-text-secondary)">{meta.subtitle}</p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <FreshnessBadge
              stale={isStale}
              ageSeconds={collectorInfo?.freshness?.age_seconds ?? null}
              timestamp={assessment?.evaluated_at ?? collectorInfo?.freshness?.last_success_at}
            />
            <Button variant="default" onClick={onBackToOverview}>
              <span className="inline-flex items-center gap-1">
                <UiIcon name="chevron-left" size={12} />
                <span>Overview</span>
              </span>
            </Button>
          </div>
        </div>

        <p className="text-xs leading-relaxed text-(--fi-text-primary)">
          {assessment?.summary ?? `Waiting for ${meta.label.toLowerCase()} domain health assessment.`}
        </p>

        <div className="flex flex-wrap items-center gap-3 text-xs text-(--fi-text-muted)">
          <span>Confidence: {assessment?.confidence ?? 'unknown'}</span>
          <span>·</span>
          <span className="tabular-nums">Observations: {assessment?.observation_count ?? 0}</span>
          {collectorInfo?.freshness?.last_duration_ms !== null &&
          collectorInfo?.freshness?.last_duration_ms !== undefined ? (
            <>
              <span>·</span>
              <span className="font-mono tabular-nums">
                Last collect: {collectorInfo.freshness.last_duration_ms.toFixed(1)} ms
              </span>
            </>
          ) : null}
        </div>
      </section>

      {assessment && assessment.data_quality_notes.length > 0 ? (
        <section
          aria-label="Data quality and permission notes"
          className="fi-card-inset flex flex-col gap-1.5 px-4 py-3"
        >
          <span className="fi-section-title">Data Quality & Capability Notes</span>
          <ul className="list-disc space-y-1 pl-4 text-xs text-(--fi-text-secondary)">
            {assessment.data_quality_notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </section>
      ) : null}

      {assessment && assessment.findings.length > 0 ? (
        <section aria-label="Evaluated health findings" className="flex flex-col gap-2">
          <span className="fi-section-title">Evaluated Findings ({assessment.findings.length})</span>
          <div className="flex flex-col gap-2">
            {assessment.findings.map((finding) => (
              <div
                key={`${finding.rule_id}-${finding.fingerprint}`}
                className="fi-card flex flex-col gap-1.5 p-3.5"
                style={{ borderLeft: `3px solid ${SEVERITY_CSS_VARS[finding.severity].color}` }}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} />
                    <span className="text-xs font-semibold text-(--fi-text-primary)">
                      {finding.title}
                    </span>
                  </div>
                  <Badge variant="default">
                    {finding.is_incident_candidate ? 'Incident candidate' : 'Informational context'}
                  </Badge>
                </div>
                <p className="text-xs leading-relaxed text-(--fi-text-secondary)">
                  {finding.explanation}
                </p>
                <span className="font-mono text-[11px] text-(--fi-text-muted)">
                  {finding.rule_id} · {finding.provenance}
                </span>
              </div>
            ))}
          </div>
        </section>
      ) : null}
    </div>
  )
}
