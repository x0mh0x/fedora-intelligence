import { ALL_DOMAINS, type DomainName, type SystemHealthAssessment } from '../api/types'
import { DomainIcon } from '../design/icons'
import { SEVERITY_CSS_VARS } from '../design/tokens'
import { getSeverityMeta } from './SeverityBadge'
import { DOMAIN_META } from './formatters'

export interface SystemHealthMatrixProps {
  systemHealth: SystemHealthAssessment
  onSelectDomain: (domain: DomainName) => void
}

/**
 * Primary restrained system-health visualization driven strictly by actual backend
 * domain severities — never invents a synthetic numerical health score.
 */
export function SystemHealthMatrix({ systemHealth, onSelectDomain }: SystemHealthMatrixProps) {
  const counts = ALL_DOMAINS.reduce(
    (acc, d) => {
      const sev = systemHealth.domains[d]?.severity ?? 'unknown'
      acc[sev] = (acc[sev] ?? 0) + 1
      return acc
    },
    {} as Record<string, number>
  )

  return (
    <div className="flex flex-col gap-2.5" aria-label="Domain health matrix">
      {/* Proportional 6-segment domain health ribbon */}
      <div
        className="grid grid-cols-6 gap-1.5"
        role="group"
        aria-label="Six domain health segments"
      >
        {ALL_DOMAINS.map((domain) => {
          const assessment = systemHealth.domains[domain]
          const sev = assessment?.severity ?? 'unknown'
          const vars = SEVERITY_CSS_VARS[sev]
          const sevMeta = getSeverityMeta(sev)
          return (
            <button
              key={domain}
              type="button"
              onClick={() => onSelectDomain(domain)}
              title={`${DOMAIN_META[domain].label}: ${sevMeta.label} — ${assessment?.summary ?? ''}`}
              aria-label={`${DOMAIN_META[domain].label} health: ${sevMeta.label}`}
              className="fi-matrix-seg"
            >
              <div
                aria-hidden="true"
                className="h-1.5 w-full rounded-full"
                style={{ background: vars.color }}
              />
              <div className="flex items-center justify-between gap-1">
                <span className="flex min-w-0 items-center gap-1.5 text-[11px] font-medium text-(--fi-text-primary)">
                  <DomainIcon domain={domain} size={13} className="text-(--fi-text-muted)" />
                  <span className="truncate">{DOMAIN_META[domain].label}</span>
                </span>
              </div>
              <span className="text-[10px] font-medium" style={{ color: vars.text }}>
                {sevMeta.label}
              </span>
            </button>
          )
        })}
      </div>

      {/* Compact real-count breakdown legend */}
      <div className="flex flex-wrap items-center gap-3 text-[11px] text-(--fi-text-muted)">
        {(['healthy', 'attention', 'warning', 'critical', 'info', 'unknown'] as const)
          .filter((s) => (counts[s] ?? 0) > 0)
          .map((s) => (
            <span key={s} className="inline-flex items-center gap-1.5 tabular-nums">
              <span
                aria-hidden="true"
                className="inline-block h-2 w-2 rounded-full"
                style={{ background: SEVERITY_CSS_VARS[s].color }}
              />
              <span>
                {counts[s]} {getSeverityMeta(s).label}
              </span>
            </span>
          ))}
      </div>
    </div>
  )
}
