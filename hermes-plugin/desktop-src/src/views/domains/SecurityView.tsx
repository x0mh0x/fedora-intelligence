import { Badge, Button } from '@hermes/plugin-sdk'
import type { JournalProbeResponse, NormalizedObservation } from '../../api/types'
import { AvailabilityBadge } from '../../components/AvailabilityBadge'
import { MetricCard } from '../../components/MetricCard'
import { StateBanner } from '../../components/StateBanner'
import {
  asBoolVal,
  asNum,
  asObj,
  asStr,
  asStrList,
  findObservation,
} from '../../components/formatters'

export interface SecurityViewProps {
  observations: readonly NormalizedObservation[]
  journalProbe: JournalProbeResponse | undefined
  onOpenNetwork: () => void
}

export function SecurityView({ observations, journalProbe, onOpenNetwork }: SecurityViewProps) {
  const seObs = findObservation(observations, 'selinux_status')
  const auditObs = findObservation(observations, 'audit_avc_visibility')
  const kernelObs = findObservation(observations, 'kernel_security_posture')
  const listenerSumObs = findObservation(observations, 'listener_exposure_summary')

  const se = asObj(seObs?.value)
  const audit = asObj(auditObs?.value)
  const kernel = asObj(kernelObs?.value)
  const lsum = asObj(listenerSumObs?.value)

  if (observations.length === 0 && !journalProbe) {
    return (
      <StateBanner
        kind="empty"
        title="No security observations available"
        message="SELinux, audit visibility, and kernel security telemetry has not been reported yet."
      />
    )
  }

  const avcCount = asNum(audit?.avc_record_count)
  const journalScope = journalProbe?.probe?.journal_scope ?? asStr(audit?.journal_scope) ?? 'user_only'
  const dataThreshold = journalProbe?.probe?.data_threshold_bytes ?? null

  return (
    <div className="flex flex-col gap-4">
      {/* SELinux Enforcement Posture */}
      <section aria-label="SELinux enforcement posture" className="flex flex-col gap-2.5">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
            SELinux Posture
          </h3>
          {seObs ? (
            <AvailabilityBadge availability={seObs.availability} reason={seObs.availability_reason} />
          ) : null}
        </div>
        {se ? (
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
            <MetricCard
              label="Observed Mode"
              value={asStr(se.mode) ?? 'unknown'}
              subtext={asBoolVal(se.enabled) === true ? 'SELinux enabled' : 'Not enabled'}
            />
            <MetricCard
              label="Configured Mode"
              value={asStr(se.configured_mode) ?? 'Unavailable'}
              subtext="/etc/selinux/config"
            />
            <MetricCard
              label="Policy Type"
              value={asStr(se.policy_type) ?? 'Unavailable'}
              subtext={
                asNum(se.policy_version) !== null ? `Policy v${asNum(se.policy_version)}` : null
              }
            />
            <MetricCard
              label="selinuxfs"
              value={asBoolVal(se.selinuxfs_mounted) === true ? 'Mounted' : 'Not mounted'}
            />
          </div>
        ) : (
          <StateBanner
            kind="empty"
            title="SELinux status unavailable"
            message={seObs?.availability_reason ?? 'Unable to read SELinux runtime state.'}
          />
        )}
      </section>

      {/* Audit & Journal Security Boundaries */}
      <section aria-label="Audit and journal visibility boundaries" className="flex flex-col gap-2.5">
        <h3 className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
          Audit & Journal Visibility Boundaries
        </h3>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-(--ui-text-primary)">
                Audit Service & AVC Visibility
              </span>
              {auditObs ? (
                <AvailabilityBadge
                  availability={auditObs.availability}
                  reason={auditObs.availability_reason}
                />
              ) : null}
            </div>
            <div className="text-xs text-(--ui-text-secondary)">
              auditd.service:{' '}
              <span className="font-mono">
                {asStr(audit?.audit_service_active_state) ?? 'unknown'}
              </span>{' '}
              ({asStr(audit?.audit_service_availability) ?? 'unknown'})
            </div>
            <div className="text-xs text-(--ui-text-secondary)">
              AVC Record Count:{' '}
              <span className="font-mono">
                {avcCount !== null ? String(avcCount) : 'Unavailable (permission-limited — not zero)'}
              </span>
            </div>
            <p className="text-xs text-(--ui-text-tertiary)">
              {auditObs?.availability_reason ??
                'Audit logs require privileged access; unprivileged mode never infers zero AVC events.'}
            </p>
          </div>

          <div className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-(--ui-text-primary)">
                Journal Scope Policy
              </span>
              <Badge variant="default">FI_JOURNAL_SCOPE={journalScope}</Badge>
            </div>
            <div className="text-xs text-(--ui-text-secondary)">
              System journal:{' '}
              {journalProbe?.probe?.system_journal_policy_disabled !== false
                ? 'Disabled by policy (user_only)'
                : journalProbe?.probe?.system_journal_readable
                  ? 'Readable'
                  : 'Unavailable'}
            </div>
            <div className="text-xs text-(--ui-text-secondary)">
              User journal:{' '}
              {journalProbe?.probe?.user_journal_readable === true
                ? 'Readable'
                : journalProbe?.probe?.user_journal_readable === false
                  ? 'Unavailable'
                  : 'Not probed yet'}
              {dataThreshold !== null ? ` · Payload cap: ${dataThreshold} bytes` : ''}
            </div>
            <p className="text-xs text-(--ui-text-tertiary)">
              Strict least-privilege policy enforced inside fi-daemon; no privileged log escalation.
            </p>
          </div>
        </div>
      </section>

      {/* Kernel Security Posture & Listener Summary */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <section
          aria-label="Kernel security posture"
          className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-4"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
              Kernel Security Posture
            </span>
            {kernelObs ? <AvailabilityBadge availability={kernelObs.availability} /> : null}
          </div>
          {kernel ? (
            <div className="flex flex-col gap-1 text-xs text-(--ui-text-secondary)">
              <span>Lockdown mode: {asStr(kernel.lockdown_mode) ?? 'Unavailable'}</span>
              <span className="font-mono">
                kptr_restrict={asNum(kernel.kptr_restrict) ?? '?'} · yama.ptrace_scope=
                {asNum(kernel.yama_ptrace_scope) ?? '?'} · unprivileged_bpf_disabled=
                {asNum(kernel.unprivileged_bpf_disabled) ?? '?'}
              </span>
              <span>
                Security mounts: {asStrList(kernel.security_mounts).join(', ') || 'None detected'}
              </span>
            </div>
          ) : (
            <span className="text-xs text-(--ui-text-tertiary)">
              Kernel security posture unavailable.
            </span>
          )}
        </section>

        <section
          aria-label="Listener exposure summary"
          className="flex flex-col gap-2 rounded-lg border border-(--ui-border) p-4"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium uppercase tracking-wide text-(--ui-text-tertiary)">
              Listening Socket Summary
            </span>
            <Button variant="default" onClick={onOpenNetwork}>
              Inspect in Network
            </Button>
          </div>
          {lsum ? (
            <div className="grid grid-cols-2 gap-1.5 text-xs tabular-nums text-(--ui-text-secondary)">
              <span>Total listeners: {asNum(lsum.total_listeners) ?? '?'}</span>
              <span>Known expected: {asNum(lsum.known_expected_count) ?? '?'}</span>
              <span>Loopback only: {asNum(lsum.loopback_only_count) ?? '?'}</span>
              <span>Unidentified wildcard: {asNum(lsum.unidentified_wildcard_count) ?? '?'}</span>
              <span className="col-span-2 text-(--ui-text-tertiary)">
                Permission-limited attribution (other UIDs):{' '}
                {asNum(lsum.permission_limited_attribution_count) ?? '?'}
              </span>
            </div>
          ) : (
            <span className="text-xs text-(--ui-text-tertiary)">
              Listener exposure summary unavailable.
            </span>
          )}
        </section>
      </div>
    </div>
  )
}
