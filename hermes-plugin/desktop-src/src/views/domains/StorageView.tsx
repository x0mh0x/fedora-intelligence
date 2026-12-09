import { Badge } from '@hermes/plugin-sdk'
import type { HealthSeverity, NormalizedObservation } from '../../api/types'
import { AvailabilityBadge } from '../../components/AvailabilityBadge'
import { MetricCard } from '../../components/MetricCard'
import { ProgressBar } from '../../components/ProgressBar'
import { SeverityBadge } from '../../components/SeverityBadge'
import { StateBanner } from '../../components/StateBanner'
import {
  asArr,
  asNum,
  asObj,
  asStr,
  asStrList,
  filterObservationsByPrefix,
  findObservation,
  formatBytes,
  formatTempC,
} from '../../components/formatters'

export interface StorageViewProps {
  observations: readonly NormalizedObservation[]
}

function toNvmeSeverity(classification: string | null): HealthSeverity {
  if (
    classification === 'healthy' ||
    classification === 'attention' ||
    classification === 'warning' ||
    classification === 'critical'
  ) {
    return classification
  }
  return 'unknown'
}

export function StorageView({ observations }: StorageViewProps) {
  const mountObsList = filterObservationsByPrefix(observations, 'mount_usage:')
  const nvmeObsList = filterObservationsByPrefix(observations, 'nvme_smart:')
  const nvmeCapFallback = findObservation(observations, 'nvme_smart')
  const snapperObs = findObservation(observations, 'snapper_snapshots')
  const btrfsObs = findObservation(observations, 'btrfs_chunk_detail')

  if (observations.length === 0) {
    return (
      <StateBanner
        kind="empty"
        title="No storage observations available"
        message="Storage capacity and NVMe SMART telemetry has not been reported by fi-daemon yet."
      />
    )
  }

  const snapperVal = asObj(snapperObs?.value)
  const snapperConfigs = asArr(snapperVal?.configs)
    .map(asObj)
    .filter((c): c is Record<string, unknown> => c !== null)

  return (
    <div className="flex flex-col gap-4">
      {/* Physical NVMe SMART Health (distinct from filesystem capacity) */}
      <section aria-label="Physical NVMe drive health" className="flex flex-col gap-2.5">
        <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
          Physical NVMe Health (UDisks2 Read-Only SMART)
        </h3>
        {nvmeObsList.length > 0 ? (
          <div className="flex flex-col gap-3">
            {nvmeObsList.map((obs) => {
              const val = asObj(obs.value)
              const smart = asObj(val?.smart)
              const health = asObj(val?.health)
              const model = asStr(val?.model) ?? obs.feature.slice('nvme_smart:'.length)
              const cls = asStr(health?.classification)
              const warnings = asStrList(smart?.critical_warnings)
              const mediaErrors = asNum(smart?.media_errors)
              const healthNotes = asStrList(health?.notes)

              return (
                <div
                  key={obs.observation_id}
                  className="flex flex-col gap-3 rounded-lg border border-(--ui-border) p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-(--ui-text-primary)">{model}</span>
                      <SeverityBadge severity={toNvmeSeverity(cls)} />
                    </div>
                    <AvailabilityBadge
                      availability={obs.availability}
                      reason={obs.availability_reason}
                    />
                  </div>

                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <MetricCard
                      label="Temperature"
                      value={formatTempC(smart?.temperature_c)}
                      subtext={
                        asNum(smart?.warning_temp_c) !== null
                          ? `Warn >= ${formatTempC(smart?.warning_temp_c)}`
                          : null
                      }
                    />
                    <MetricCard
                      label="Estimated Wear"
                      value={
                        asNum(smart?.percent_used) !== null
                          ? `${asNum(smart?.percent_used)}% used`
                          : 'Unavailable'
                      }
                    />
                    <MetricCard
                      label="Available Spare"
                      value={
                        asNum(smart?.available_spare_percent) !== null
                          ? `${asNum(smart?.available_spare_percent)}%`
                          : 'Unavailable'
                      }
                      subtext={
                        asNum(smart?.spare_threshold_percent) !== null
                          ? `Threshold: ${asNum(smart?.spare_threshold_percent)}%`
                          : null
                      }
                    />
                    <MetricCard
                      label="Media Errors"
                      value={mediaErrors !== null ? String(mediaErrors) : 'Unavailable'}
                      subtext={
                        mediaErrors !== null && mediaErrors > 0 && cls === 'attention'
                          ? 'Historical counter only (not critical alone)'
                          : `Critical flags: ${warnings.length === 0 ? 'None' : warnings.join(', ')}`
                      }
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-(--ui-text-tertiary)">
                    <span>
                      Power-on hours:{' '}
                      {asNum(smart?.power_on_hours) !== null ? asNum(smart?.power_on_hours) : 'Unavailable'}
                    </span>
                    <span>·</span>
                    <span>Read: {formatBytes(asNum(smart?.total_data_read_bytes))}</span>
                    <span>·</span>
                    <span>Written: {formatBytes(asNum(smart?.total_data_written_bytes))}</span>
                  </div>

                  {healthNotes.length > 0 ? (
                    <p className="text-xs text-(--ui-text-secondary)">{healthNotes.join(' · ')}</p>
                  ) : null}
                </div>
              )
            })}
          </div>
        ) : (
          <StateBanner
            kind="empty"
            title="NVMe SMART telemetry unavailable"
            message={
              nvmeCapFallback?.availability_reason ??
              'No UDisks2 NVMe controller objects detected or SMART unavailable.'
            }
          />
        )}
      </section>

      {/* Filesystem Capacity */}
      <section aria-label="Filesystem capacity and mounts" className="flex flex-col gap-2.5">
        <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
          Filesystem Mounts ({mountObsList.length})
        </h3>
        {mountObsList.length > 0 ? (
          <div className="flex flex-col gap-2.5">
            {mountObsList.map((obs) => {
              const m = asObj(obs.value)
              const mp = asStr(m?.mountpoint) ?? obs.feature.slice('mount_usage:'.length)
              const fstype = asStr(m?.fstype) ?? 'unknown'
              const device = asStr(m?.device) ?? 'unknown'
              const usedPct = asNum(m?.used_percent)
              const usedBytes = asNum(m?.used_bytes)
              const totalBytes = asNum(m?.total_bytes)
              const availBytes = asNum(m?.available_bytes)

              return (
                <div
                  key={obs.observation_id}
                  className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-(--ui-text-primary)">
                        {mp}
                      </span>
                      <Badge variant="default">{fstype}</Badge>
                    </div>
                    <span className="font-mono text-xs text-(--ui-text-tertiary)">{device}</span>
                  </div>
                  {usedPct !== null ? (
                    <ProgressBar
                      label={`${formatBytes(usedBytes)} used of ${formatBytes(totalBytes)}`}
                      value={usedPct}
                      valueText={`${usedPct.toFixed(1)}% (${formatBytes(availBytes)} free)`}
                    />
                  ) : (
                    <span className="text-xs text-(--ui-text-tertiary)">Capacity unavailable</span>
                  )}
                </div>
              )
            })}
          </div>
        ) : (
          <StateBanner
            kind="empty"
            title="No persistent filesystem mounts reported"
            message="Mount usage telemetry is currently unavailable."
          />
        )}
      </section>

      {/* Snapper & Btrfs Permission Boundaries */}
      <section aria-label="Snapshot and Btrfs visibility" className="flex flex-col gap-2.5">
        <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
          Snapshot & Btrfs Visibility
        </h3>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-(--ui-text-primary)">Snapper Snapshots</span>
              {snapperObs ? (
                <AvailabilityBadge
                  availability={snapperObs.availability}
                  reason={snapperObs.availability_reason}
                />
              ) : null}
            </div>
            {snapperConfigs.length > 0 ? (
              <div className="text-xs text-(--ui-text-secondary)">
                Configs:{' '}
                {snapperConfigs
                  .map((c) => `${asStr(c.config_name) ?? '?'} -> ${asStr(c.subvolume) ?? '?'}`)
                  .join(', ')}
              </div>
            ) : null}
            <div className="text-xs text-(--ui-text-tertiary)">
              {snapperObs?.availability === 'permission_limited'
                ? 'Snapshot count: Unavailable (permission-limited — not zero).'
                : snapperObs?.availability_reason ?? 'Snapshot status reported by org.opensuse.Snapper.'}
            </div>
          </div>

          {btrfsObs ? (
            <div className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-3.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-(--ui-text-primary)">
                  Btrfs Chunk Allocation
                </span>
                <AvailabilityBadge
                  availability={btrfsObs.availability}
                  reason={btrfsObs.availability_reason}
                />
              </div>
              <div className="text-xs text-(--ui-text-tertiary)">
                {btrfsObs.availability_reason ??
                  'Detailed Btrfs chunk allocation requires privileged root ioctl.'}
              </div>
            </div>
          ) : null}
        </div>
      </section>
    </div>
  )
}
