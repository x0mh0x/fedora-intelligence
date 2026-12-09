import { Badge } from '@hermes/plugin-sdk'
import type { NormalizedObservation } from '../../api/types'
import { AvailabilityBadge } from '../../components/AvailabilityBadge'
import { MetricCard } from '../../components/MetricCard'
import { ProgressBar } from '../../components/ProgressBar'
import { StateBanner } from '../../components/StateBanner'
import {
  asBoolVal,
  asNum,
  asObj,
  asStr,
  asStrList,
  findObservation,
  formatPercent,
} from '../../components/formatters'

export interface PowerViewProps {
  observations: readonly NormalizedObservation[]
}

function formatChargeStateLabel(chargeState: string | null, thresholdPause: boolean): string {
  if (thresholdPause || chargeState === 'threshold_controlled') {
    return 'Threshold-Controlled Pause'
  }
  switch (chargeState) {
    case 'charging':
      return 'Charging'
    case 'discharging':
      return 'Discharging'
    case 'full':
      return 'Full'
    case 'not_charging':
      return 'Not Charging'
    default:
      return 'Unknown'
  }
}

export function PowerView({ observations }: PowerViewProps) {
  const acObs = findObservation(observations, 'ac_power')
  const chargeObs = findObservation(observations, 'battery_charge')
  const healthObs = findObservation(observations, 'battery_health')
  const profileObs = findObservation(observations, 'power_profile')

  const charge = asObj(chargeObs?.value)
  const health = asObj(healthObs?.value)
  const profile = asObj(profileObs?.value)

  if (observations.length === 0) {
    return (
      <StateBanner
        kind="empty"
        title="No power observations available"
        message="Power and battery telemetry has not been reported by fi-daemon yet."
      />
    )
  }

  const onAc = asBoolVal(acObs?.value) ?? asBoolVal(charge?.on_ac_power)
  const pct = asNum(charge?.percentage)
  const startThreshold = asNum(charge?.charge_start_threshold)
  const endThreshold = asNum(charge?.charge_end_threshold)
  const thresholdPause = asBoolVal(charge?.threshold_controlled_pause) === true
  const chargeState = asStr(charge?.charge_state)
  const rawStatus = asStr(charge?.raw_status)

  const healthPct = asNum(health?.health_percent)
  const cycles = asNum(health?.cycle_count)
  const fullWh = asNum(health?.energy_full_wh)
  const designWh = asNum(health?.energy_full_design_wh)

  const activeProfile = asStr(profile?.active_profile)
  const availableProfiles = asStrList(profile?.available_profiles)
  const profileDriver = asStr(profile?.driver)

  return (
    <div className="flex flex-col gap-4">
      {/* Charge & Thresholds */}
      <section aria-label="Battery charge and thresholds" className="flex flex-col gap-2.5">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            Charge Level & Thresholds
          </h3>
          {chargeObs ? (
            <AvailabilityBadge
              availability={chargeObs.availability}
              reason={chargeObs.availability_reason}
            />
          ) : null}
        </div>

        {chargeObs?.availability === 'not_detected' ? (
          <StateBanner
            kind="empty"
            title="No battery detected"
            message="No battery was reported via sysfs or UPower on this host."
          />
        ) : charge ? (
          <div className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm font-semibold tabular-nums text-(--ui-text-primary)">
                  {formatPercent(pct, 0)}
                </span>
                <Badge variant="default">
                  {formatChargeStateLabel(chargeState, thresholdPause)}
                </Badge>
                <Badge variant="default">
                  {onAc === true ? 'AC Connected' : onAc === false ? 'On Battery' : 'AC Unknown'}
                </Badge>
              </div>
              {startThreshold !== null && endThreshold !== null ? (
                <span className="font-mono text-xs tabular-nums text-(--ui-text-secondary)">
                  Thresholds: {startThreshold}% – {endThreshold}%
                </span>
              ) : null}
            </div>

            {pct !== null ? (
              <ProgressBar
                label="Current Charge"
                value={pct}
                valueText={formatPercent(pct, 0)}
                thresholdStart={startThreshold}
                thresholdEnd={endThreshold}
              />
            ) : null}

            {thresholdPause ? (
              <p className="text-xs text-(--ui-text-secondary)">
                Charging is intentionally paused within the configured {startThreshold ?? '?'}%–
                {endThreshold ?? '?'}% hardware charge thresholds while on AC power (raw status:{' '}
                {rawStatus ?? 'Not charging'}). This is expected protective behavior, not a fault.
              </p>
            ) : rawStatus ? (
              <p className="text-xs text-(--ui-text-tertiary)">Hardware status: {rawStatus}</p>
            ) : null}
          </div>
        ) : (
          <StateBanner
            kind="empty"
            title="Battery charge telemetry unavailable"
            message={chargeObs?.availability_reason ?? 'Unable to read current battery charge.'}
          />
        )}
      </section>

      {/* Battery Health & Wear (explicitly separated from current charge) */}
      <section aria-label="Battery health and long-term wear" className="flex flex-col gap-2.5">
        <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
          Battery Health & Wear (Independent of Charge Level)
        </h3>
        {health ? (
          <div className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4">
            {healthPct !== null ? (
              <ProgressBar
                label="Retained Design Capacity"
                value={Math.min(100, healthPct)}
                valueText={formatPercent(healthPct, 2)}
              />
            ) : null}
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <MetricCard label="Battery Health" value={formatPercent(healthPct, 2)} />
              <MetricCard
                label="Cycle Count"
                value={cycles !== null ? `${cycles} cycles` : 'Unavailable'}
              />
              <MetricCard
                label="Full vs Design Capacity"
                value={
                  fullWh !== null && designWh !== null
                    ? `${fullWh.toFixed(2)} / ${designWh.toFixed(2)} Wh`
                    : 'Unavailable'
                }
              />
            </div>
          </div>
        ) : (
          <StateBanner
            kind="empty"
            title="Battery health wear data unavailable"
            message={healthObs?.availability_reason ?? 'Design capacity telemetry not available.'}
          />
        )}
      </section>

      {/* Read-Only Power Profile */}
      <section
        aria-label="Power profile (read-only)"
        className="flex flex-col gap-2.5 rounded-lg border border-(--ui-border) p-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            System Power Profile (Read-Only)
          </span>
          {profileObs ? (
            <AvailabilityBadge
              availability={profileObs.availability}
              reason={profileObs.availability_reason}
            />
          ) : null}
        </div>
        {profile ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold text-(--ui-text-primary)">
                {activeProfile ?? 'Unavailable'}
              </span>
              {profileDriver ? (
                <span className="font-mono text-xs text-(--ui-text-tertiary)">
                  driver={profileDriver}
                </span>
              ) : null}
            </div>
            {availableProfiles.length > 0 ? (
              <div className="flex flex-wrap items-center gap-1.5 text-xs text-(--ui-text-secondary)">
                <span>Available profiles:</span>
                {availableProfiles.map((p) => (
                  <Badge key={p} variant="default">
                    {p === activeProfile ? `${p} (active)` : p}
                  </Badge>
                ))}
              </div>
            ) : null}
            <p className="text-xs text-(--ui-text-tertiary)">
              Read-only observation via UPower.PowerProfiles. Profile and threshold changes are
              disabled in M1.
            </p>
          </>
        ) : (
          <span className="text-xs text-(--ui-text-tertiary)">
            Power profile telemetry unavailable.
          </span>
        )}
      </section>
    </div>
  )
}
