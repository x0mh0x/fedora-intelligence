/**
 * Fedora Intelligence — M1-D5 Plugin-Scoped Visual Design System Tokens
 *
 * Design language: GNOME Adwaita × Linear × ChatGPT × modern observability.
 *
 * Strict host isolation:
 * - Every CSS custom property (`--fi-*`) and utility class (`.fi-*`) is strictly
 *   scoped under `.fi-root` — never modifies `:root`, `body`, or Hermes core markup.
 * - Inherits Hermes Desktop's real `--ui-*` theme tokens where available, with
 *   intentional warm-neutral Light and deep-graphite Dark fallbacks.
 * - Respects `@media (prefers-reduced-motion: reduce)` and `:root.dark` / `.dark`.
 */

import type { HealthSeverity } from '../api/types'

export interface ThemeTokenSet {
  bgCanvas: string
  surfacePrimary: string
  surfaceSecondary: string
  surfaceElevated: string
  surfaceInteractiveHover: string
  surfaceSelected: string
  borderSubtle: string
  borderDefault: string
  borderStrong: string
  textPrimary: string
  textSecondary: string
  textMuted: string
  textSubtle: string
  accent: string
  accentSoft: string
  accentBorder: string
  accentText: string
  healthy: string
  healthySoft: string
  healthyBorder: string
  healthyText: string
  info: string
  infoSoft: string
  infoBorder: string
  infoText: string
  attention: string
  attentionSoft: string
  attentionBorder: string
  attentionText: string
  warning: string
  warningSoft: string
  warningBorder: string
  warningText: string
  critical: string
  criticalSoft: string
  criticalBorder: string
  criticalText: string
  unknown: string
  unknownSoft: string
  unknownBorder: string
  unknownText: string
  shadowSm: string
  shadowMd: string
  shadowDrawer: string
  focusRing: string
  btnPrimaryBg: string
  btnPrimaryFg: string
  btnPrimaryBorder: string
  btnPrimaryHover: string
  btnPrimaryActive: string
  btnSecondaryBg: string
  btnSecondaryFg: string
  btnSecondaryBorder: string
  btnSecondaryHover: string
  btnSecondaryActive: string
  btnQuietFg: string
  btnQuietHover: string
  btnQuietActive: string
}

export const LIGHT_THEME_TOKENS: ThemeTokenSet = {
  bgCanvas: 'var(--ui-bg-chrome, #f6f6f4)',
  surfacePrimary: 'var(--ui-bg-editor, #ffffff)',
  surfaceSecondary: 'var(--ui-bg-tertiary, #f1f2f0)',
  surfaceElevated: 'var(--ui-bg-elevated, #ffffff)',
  surfaceInteractiveHover: 'color-mix(in srgb, var(--ui-bg-editor, #ffffff) 94%, #3584e4 6%)',
  surfaceSelected: 'color-mix(in srgb, var(--ui-bg-editor, #ffffff) 90%, #3584e4 10%)',
  borderSubtle: 'var(--ui-stroke-tertiary, rgba(24, 24, 27, 0.08))',
  borderDefault: 'var(--ui-stroke-secondary, rgba(24, 24, 27, 0.13))',
  borderStrong: 'var(--ui-stroke-primary, rgba(24, 24, 27, 0.24))',
  textPrimary: 'var(--ui-text-primary, #18181b)',
  textSecondary: 'var(--ui-text-secondary, #4b515c)',
  textMuted: 'var(--ui-text-tertiary, #6c727f)',
  textSubtle: 'var(--ui-text-quaternary, #8b919e)',
  accent: '#3584e4',
  accentSoft: 'rgba(53, 132, 228, 0.10)',
  accentBorder: 'rgba(53, 132, 228, 0.28)',
  accentText: '#1c64bd',
  healthy: '#26a269',
  healthySoft: 'rgba(38, 162, 105, 0.10)',
  healthyBorder: 'rgba(38, 162, 105, 0.26)',
  healthyText: '#19754b',
  info: '#3584e4',
  infoSoft: 'rgba(53, 132, 228, 0.10)',
  infoBorder: 'rgba(53, 132, 228, 0.26)',
  infoText: '#1c64bd',
  attention: '#c58612',
  attentionSoft: 'rgba(197, 134, 18, 0.11)',
  attentionBorder: 'rgba(197, 134, 18, 0.30)',
  attentionText: '#8f5d06',
  warning: '#d0681e',
  warningSoft: 'rgba(208, 104, 30, 0.11)',
  warningBorder: 'rgba(208, 104, 30, 0.30)',
  warningText: '#9c470c',
  critical: '#c01c28',
  criticalSoft: 'rgba(192, 28, 40, 0.10)',
  criticalBorder: 'rgba(192, 28, 40, 0.30)',
  criticalText: '#9a1420',
  unknown: '#6c727f',
  unknownSoft: 'rgba(108, 114, 127, 0.10)',
  unknownBorder: 'rgba(108, 114, 127, 0.24)',
  unknownText: '#4b515c',
  shadowSm: '0 1px 2px rgba(15, 23, 42, 0.04), 0 0 0 1px rgba(15, 23, 42, 0.02)',
  shadowMd: '0 4px 12px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.04)',
  shadowDrawer: '0 8px 24px rgba(15, 23, 42, 0.09), 0 2px 6px rgba(15, 23, 42, 0.05)',
  focusRing: '0 0 0 2px rgba(53, 132, 228, 0.45)',
  btnPrimaryBg: 'rgba(53, 132, 228, 0.11)',
  btnPrimaryFg: '#1b59a8',
  btnPrimaryBorder: 'rgba(53, 132, 228, 0.26)',
  btnPrimaryHover: 'rgba(53, 132, 228, 0.17)',
  btnPrimaryActive: 'rgba(53, 132, 228, 0.23)',
  btnSecondaryBg: 'var(--ui-bg-editor, #ffffff)',
  btnSecondaryFg: 'var(--ui-text-primary, #18181b)',
  btnSecondaryBorder: 'var(--ui-stroke-secondary, rgba(24, 24, 27, 0.14))',
  btnSecondaryHover: 'var(--ui-bg-tertiary, #f1f2f0)',
  btnSecondaryActive: 'rgba(24, 24, 27, 0.08)',
  btnQuietFg: 'var(--ui-text-secondary, #4b515c)',
  btnQuietHover: 'rgba(24, 24, 27, 0.055)',
  btnQuietActive: 'rgba(24, 24, 27, 0.095)',
}

export const DARK_THEME_TOKENS: ThemeTokenSet = {
  bgCanvas: 'var(--ui-bg-chrome, #14161a)',
  surfacePrimary: 'var(--ui-bg-card, #1b1e24)',
  surfaceSecondary: 'var(--ui-bg-tertiary, #16181d)',
  surfaceElevated: 'var(--ui-bg-elevated, #21252d)',
  surfaceInteractiveHover: 'color-mix(in srgb, var(--ui-bg-card, #1b1e24) 90%, #62a0ea 10%)',
  surfaceSelected: 'color-mix(in srgb, var(--ui-bg-card, #1b1e24) 86%, #62a0ea 14%)',
  borderSubtle: 'var(--ui-stroke-tertiary, rgba(255, 255, 255, 0.07))',
  borderDefault: 'var(--ui-stroke-secondary, rgba(255, 255, 255, 0.12))',
  borderStrong: 'var(--ui-stroke-primary, rgba(255, 255, 255, 0.22))',
  textPrimary: 'var(--ui-text-primary, #f1f3f6)',
  textSecondary: 'var(--ui-text-secondary, #adb4c0)',
  textMuted: 'var(--ui-text-tertiary, #7f8796)',
  textSubtle: 'var(--ui-text-quaternary, #5e6675)',
  accent: '#62a0ea',
  accentSoft: 'rgba(98, 160, 234, 0.14)',
  accentBorder: 'rgba(98, 160, 234, 0.34)',
  accentText: '#99c1f1',
  healthy: '#57d195',
  healthySoft: 'rgba(87, 209, 149, 0.13)',
  healthyBorder: 'rgba(87, 209, 149, 0.30)',
  healthyText: '#8ff0be',
  info: '#62a0ea',
  infoSoft: 'rgba(98, 160, 234, 0.14)',
  infoBorder: 'rgba(98, 160, 234, 0.30)',
  infoText: '#99c1f1',
  attention: '#f0b849',
  attentionSoft: 'rgba(240, 184, 73, 0.14)',
  attentionBorder: 'rgba(240, 184, 73, 0.32)',
  attentionText: '#f8d27d',
  warning: '#f08b49',
  warningSoft: 'rgba(240, 139, 73, 0.15)',
  warningBorder: 'rgba(240, 139, 73, 0.34)',
  warningText: '#ffb380',
  critical: '#f26b75',
  criticalSoft: 'rgba(242, 107, 117, 0.16)',
  criticalBorder: 'rgba(242, 107, 117, 0.38)',
  criticalText: '#ffa3aa',
  unknown: '#8b93a3',
  unknownSoft: 'rgba(139, 147, 163, 0.13)',
  unknownBorder: 'rgba(139, 147, 163, 0.28)',
  unknownText: '#c0c6d2',
  shadowSm: '0 1px 2px rgba(0, 0, 0, 0.24), inset 0 1px 0 rgba(255, 255, 255, 0.03)',
  shadowMd: '0 6px 18px rgba(0, 0, 0, 0.32), inset 0 1px 0 rgba(255, 255, 255, 0.04)',
  shadowDrawer: '0 12px 32px rgba(0, 0, 0, 0.44), inset 0 1px 0 rgba(255, 255, 255, 0.05)',
  focusRing: '0 0 0 2px rgba(98, 160, 234, 0.55)',
  btnPrimaryBg: 'rgba(98, 160, 234, 0.15)',
  btnPrimaryFg: '#a9ccf5',
  btnPrimaryBorder: 'rgba(98, 160, 234, 0.30)',
  btnPrimaryHover: 'rgba(98, 160, 234, 0.23)',
  btnPrimaryActive: 'rgba(98, 160, 234, 0.29)',
  btnSecondaryBg: 'rgba(255, 255, 255, 0.04)',
  btnSecondaryFg: 'var(--ui-text-primary, #f1f3f6)',
  btnSecondaryBorder: 'var(--ui-stroke-secondary, rgba(255, 255, 255, 0.13))',
  btnSecondaryHover: 'rgba(255, 255, 255, 0.085)',
  btnSecondaryActive: 'rgba(255, 255, 255, 0.13)',
  btnQuietFg: 'var(--ui-text-secondary, #adb4c0)',
  btnQuietHover: 'rgba(255, 255, 255, 0.065)',
  btnQuietActive: 'rgba(255, 255, 255, 0.11)',
}

export const LAYOUT_TOKENS = {
  space1: '4px',
  space2: '8px',
  space3: '12px',
  space4: '16px',
  space5: '20px',
  space6: '24px',
  radiusSm: '6px',
  radiusMd: '10px',
  radiusLg: '14px',
  radiusPill: '9999px',
  textXs: '0.75rem',
  textSm: '0.8125rem',
  textBase: '0.875rem',
  textLg: '1.0625rem',
  textXl: '1.25rem',
  iconSm: '14px',
  iconMd: '16px',
  iconLg: '20px',
  controlSm: '28px',
  controlMd: '32px',
  controlLg: '36px',
  durationFast: '120ms',
  durationBase: '180ms',
  ease: 'cubic-bezier(0.2, 0, 0, 1)',
} as const

export const SEVERITY_CSS_VARS: Record<
  HealthSeverity,
  { color: string; soft: string; border: string; text: string }
> = {
  healthy: {
    color: 'var(--fi-healthy)',
    soft: 'var(--fi-healthy-soft)',
    border: 'var(--fi-healthy-border)',
    text: 'var(--fi-healthy-text)',
  },
  info: {
    color: 'var(--fi-info)',
    soft: 'var(--fi-info-soft)',
    border: 'var(--fi-info-border)',
    text: 'var(--fi-info-text)',
  },
  attention: {
    color: 'var(--fi-attention)',
    soft: 'var(--fi-attention-soft)',
    border: 'var(--fi-attention-border)',
    text: 'var(--fi-attention-text)',
  },
  warning: {
    color: 'var(--fi-warning)',
    soft: 'var(--fi-warning-soft)',
    border: 'var(--fi-warning-border)',
    text: 'var(--fi-warning-text)',
  },
  critical: {
    color: 'var(--fi-critical)',
    soft: 'var(--fi-critical-soft)',
    border: 'var(--fi-critical-border)',
    text: 'var(--fi-critical-text)',
  },
  unknown: {
    color: 'var(--fi-unknown)',
    soft: 'var(--fi-unknown-soft)',
    border: 'var(--fi-unknown-border)',
    text: 'var(--fi-unknown-text)',
  },
}

function serializeThemeVars(t: ThemeTokenSet): string {
  return [
    `--fi-bg-canvas: ${t.bgCanvas};`,
    `--fi-surface-primary: ${t.surfacePrimary};`,
    `--fi-surface-secondary: ${t.surfaceSecondary};`,
    `--fi-surface-elevated: ${t.surfaceElevated};`,
    `--fi-surface-hover: ${t.surfaceInteractiveHover};`,
    `--fi-surface-selected: ${t.surfaceSelected};`,
    `--fi-border-subtle: ${t.borderSubtle};`,
    `--fi-border-default: ${t.borderDefault};`,
    `--fi-border-strong: ${t.borderStrong};`,
    `--fi-text-primary: ${t.textPrimary};`,
    `--fi-text-secondary: ${t.textSecondary};`,
    `--fi-text-muted: ${t.textMuted};`,
    `--fi-text-subtle: ${t.textSubtle};`,
    `--fi-accent: ${t.accent};`,
    `--fi-accent-soft: ${t.accentSoft};`,
    `--fi-accent-border: ${t.accentBorder};`,
    `--fi-accent-text: ${t.accentText};`,
    `--fi-healthy: ${t.healthy};`,
    `--fi-healthy-soft: ${t.healthySoft};`,
    `--fi-healthy-border: ${t.healthyBorder};`,
    `--fi-healthy-text: ${t.healthyText};`,
    `--fi-info: ${t.info};`,
    `--fi-info-soft: ${t.infoSoft};`,
    `--fi-info-border: ${t.infoBorder};`,
    `--fi-info-text: ${t.infoText};`,
    `--fi-attention: ${t.attention};`,
    `--fi-attention-soft: ${t.attentionSoft};`,
    `--fi-attention-border: ${t.attentionBorder};`,
    `--fi-attention-text: ${t.attentionText};`,
    `--fi-warning: ${t.warning};`,
    `--fi-warning-soft: ${t.warningSoft};`,
    `--fi-warning-border: ${t.warningBorder};`,
    `--fi-warning-text: ${t.warningText};`,
    `--fi-critical: ${t.critical};`,
    `--fi-critical-soft: ${t.criticalSoft};`,
    `--fi-critical-border: ${t.criticalBorder};`,
    `--fi-critical-text: ${t.criticalText};`,
    `--fi-unknown: ${t.unknown};`,
    `--fi-unknown-soft: ${t.unknownSoft};`,
    `--fi-unknown-border: ${t.unknownBorder};`,
    `--fi-unknown-text: ${t.unknownText};`,
    `--fi-shadow-sm: ${t.shadowSm};`,
    `--fi-shadow-md: ${t.shadowMd};`,
    `--fi-shadow-drawer: ${t.shadowDrawer};`,
    `--fi-focus-ring: ${t.focusRing};`,
    `--fi-btn-primary-bg: ${t.btnPrimaryBg};`,
    `--fi-btn-primary-fg: ${t.btnPrimaryFg};`,
    `--fi-btn-primary-border: ${t.btnPrimaryBorder};`,
    `--fi-btn-primary-hover: ${t.btnPrimaryHover};`,
    `--fi-btn-primary-active: ${t.btnPrimaryActive};`,
    `--fi-btn-secondary-bg: ${t.btnSecondaryBg};`,
    `--fi-btn-secondary-fg: ${t.btnSecondaryFg};`,
    `--fi-btn-secondary-border: ${t.btnSecondaryBorder};`,
    `--fi-btn-secondary-hover: ${t.btnSecondaryHover};`,
    `--fi-btn-secondary-active: ${t.btnSecondaryActive};`,
    `--fi-btn-quiet-fg: ${t.btnQuietFg};`,
    `--fi-btn-quiet-hover: ${t.btnQuietHover};`,
    `--fi-btn-quiet-active: ${t.btnQuietActive};`,
  ].join('\n  ')
}

export const FI_DESIGN_STYLESHEET = `
.fi-root {
  ${serializeThemeVars(LIGHT_THEME_TOKENS)}
  --fi-space-1: ${LAYOUT_TOKENS.space1};
  --fi-space-2: ${LAYOUT_TOKENS.space2};
  --fi-space-3: ${LAYOUT_TOKENS.space3};
  --fi-space-4: ${LAYOUT_TOKENS.space4};
  --fi-space-5: ${LAYOUT_TOKENS.space5};
  --fi-space-6: ${LAYOUT_TOKENS.space6};
  --fi-radius-sm: ${LAYOUT_TOKENS.radiusSm};
  --fi-radius-md: ${LAYOUT_TOKENS.radiusMd};
  --fi-radius-lg: ${LAYOUT_TOKENS.radiusLg};
  --fi-radius-pill: ${LAYOUT_TOKENS.radiusPill};
  --fi-text-xs: ${LAYOUT_TOKENS.textXs};
  --fi-text-sm: ${LAYOUT_TOKENS.textSm};
  --fi-text-base: ${LAYOUT_TOKENS.textBase};
  --fi-text-lg: ${LAYOUT_TOKENS.textLg};
  --fi-text-xl: ${LAYOUT_TOKENS.textXl};
  --fi-icon-sm: ${LAYOUT_TOKENS.iconSm};
  --fi-icon-md: ${LAYOUT_TOKENS.iconMd};
  --fi-icon-lg: ${LAYOUT_TOKENS.iconLg};
  --fi-control-sm: ${LAYOUT_TOKENS.controlSm};
  --fi-control-md: ${LAYOUT_TOKENS.controlMd};
  --fi-control-lg: ${LAYOUT_TOKENS.controlLg};
  --fi-duration-fast: ${LAYOUT_TOKENS.durationFast};
  --fi-duration-base: ${LAYOUT_TOKENS.durationBase};
  --fi-ease: ${LAYOUT_TOKENS.ease};
  color: var(--fi-text-primary);
  min-width: 0;
  width: 100%;
  -webkit-font-smoothing: antialiased;
}

.dark .fi-root,
:root.dark .fi-root,
.fi-root[data-fi-color-scheme="dark"] {
  ${serializeThemeVars(DARK_THEME_TOKENS)}
}

.fi-root .fi-shell {
  margin: 0 auto;
  width: 100%;
  max-width: 1120px;
  padding: clamp(16px, 2.2vw, 28px);
  display: flex;
  flex-direction: column;
  gap: 18px;
  min-width: 0;
}

.fi-root .fi-card {
  background: var(--fi-surface-primary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-lg);
  box-shadow: var(--fi-shadow-sm);
  min-width: 0;
}

.fi-root .fi-card-inset {
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-md);
  min-width: 0;
}

.fi-root .fi-card-interactive {
  background: var(--fi-surface-primary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-lg);
  box-shadow: var(--fi-shadow-sm);
  min-width: 0;
  cursor: pointer;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    box-shadow var(--fi-duration-fast) var(--fi-ease),
    transform var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-card-interactive:hover {
  background: var(--fi-surface-hover);
  border-color: var(--fi-border-default);
  box-shadow: var(--fi-shadow-md);
}

.fi-root .fi-card-interactive:active {
  transform: translateY(0.5px);
}

.fi-root .fi-card-interactive[aria-pressed="true"] {
  background: var(--fi-surface-selected);
  border-color: var(--fi-accent-border);
  box-shadow: var(--fi-shadow-sm);
}

.fi-root .fi-drawer {
  background: var(--fi-surface-elevated);
  border: 1px solid var(--fi-border-default);
  border-radius: var(--fi-radius-lg);
  box-shadow: var(--fi-shadow-drawer);
  min-width: 0;
}

.fi-root .fi-tabbar {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  padding: 4px;
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
  border-radius: var(--fi-radius-md);
  width: fit-content;
  max-width: 100%;
}

.fi-root .fi-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: var(--fi-control-md);
  padding: 0 12px;
  border-radius: 7px;
  border: 1px solid transparent;
  background: transparent;
  color: var(--fi-text-secondary);
  font-size: var(--fi-text-xs);
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    box-shadow var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-tab:hover {
  color: var(--fi-text-primary);
  background: var(--fi-surface-hover);
}

.fi-root .fi-tab[aria-selected="true"] {
  background: var(--fi-surface-primary);
  color: var(--fi-text-primary);
  border-color: var(--fi-border-default);
  box-shadow: var(--fi-shadow-sm);
}

.fi-root .fi-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 22px;
  padding: 0 8px;
  border-radius: var(--fi-radius-pill);
  border: 1px solid var(--fi-border-subtle);
  background: var(--fi-surface-secondary);
  color: var(--fi-text-secondary);
  font-size: 11px;
  font-weight: 500;
  line-height: 1;
  white-space: nowrap;
}

.fi-root .fi-pill-healthy { background: var(--fi-healthy-soft); border-color: var(--fi-healthy-border); color: var(--fi-healthy-text); }
.fi-root .fi-pill-info { background: var(--fi-info-soft); border-color: var(--fi-info-border); color: var(--fi-info-text); }
.fi-root .fi-pill-attention { background: var(--fi-attention-soft); border-color: var(--fi-attention-border); color: var(--fi-attention-text); }
.fi-root .fi-pill-warning { background: var(--fi-warning-soft); border-color: var(--fi-warning-border); color: var(--fi-warning-text); }
.fi-root .fi-pill-critical { background: var(--fi-critical-soft); border-color: var(--fi-critical-border); color: var(--fi-critical-text); }
.fi-root .fi-pill-unknown { background: var(--fi-unknown-soft); border-color: var(--fi-unknown-border); color: var(--fi-unknown-text); }
.fi-root .fi-pill-accent { background: var(--fi-accent-soft); border-color: var(--fi-accent-border); color: var(--fi-accent-text); }
.fi-root .fi-pill-dashed { border-style: dashed; }

.fi-root .fi-icon-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 30px;
  height: 30px;
  border-radius: 8px;
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
  color: var(--fi-text-secondary);
  flex-shrink: 0;
}

.fi-root .fi-emblem {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 10px;
  background: var(--fi-accent-soft);
  border: 1px solid var(--fi-accent-border);
  color: var(--fi-accent);
  flex-shrink: 0;
}

.fi-root .fi-control {
  height: var(--fi-control-md);
  padding: 0 10px;
  border-radius: var(--fi-radius-sm);
  border: 1px solid var(--fi-border-default);
  background: var(--fi-surface-primary);
  color: var(--fi-text-primary);
  font-size: var(--fi-text-xs);
  transition: border-color var(--fi-duration-fast) var(--fi-ease),
    box-shadow var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-control:hover {
  border-color: var(--fi-border-strong);
}

.fi-root .fi-control:focus-visible,
.fi-root button:focus-visible,
.fi-root summary:focus-visible {
  outline: none;
  box-shadow: var(--fi-focus-ring);
}

.fi-root .fi-section-title {
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--fi-text-muted);
}

.fi-root .fi-banner {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 14px;
  padding: 12px 14px;
  border-radius: var(--fi-radius-md);
  border: 1px solid var(--fi-border-subtle);
  border-left-width: 3px;
  background: var(--fi-surface-secondary);
}

.fi-root .fi-banner-error,
.fi-root .fi-banner-daemon_offline {
  background: var(--fi-critical-soft);
  border-color: var(--fi-critical-border);
  border-left-color: var(--fi-critical);
}

.fi-root .fi-banner-stale {
  background: var(--fi-attention-soft);
  border-color: var(--fi-attention-border);
  border-left-color: var(--fi-attention);
}

.fi-root .fi-banner-permission_limited {
  background: var(--fi-unknown-soft);
  border-color: var(--fi-unknown-border);
  border-left-color: var(--fi-unknown);
}

.fi-root .fi-banner-empty {
  background: var(--fi-surface-secondary);
  border-color: var(--fi-border-subtle);
  border-left-color: var(--fi-border-strong);
}

.fi-root .fi-banner-loading {
  background: var(--fi-accent-soft);
  border-color: var(--fi-accent-border);
  border-left-color: var(--fi-accent);
}

.fi-root .fi-progress-track {
  position: relative;
  height: 7px;
  width: 100%;
  overflow: hidden;
  border-radius: var(--fi-radius-pill);
  background: var(--fi-surface-secondary);
  border: 1px solid var(--fi-border-subtle);
}

.fi-root .fi-progress-fill {
  height: 100%;
  border-radius: var(--fi-radius-pill);
  background: var(--fi-accent);
  transition: width var(--fi-duration-base) var(--fi-ease);
}

.fi-root .fi-row-item {
  display: flex;
  flex-direction: column;
  gap: 6px;
  width: 100%;
  padding: 12px 14px;
  text-align: left;
  background: var(--fi-surface-primary);
  border: 1px solid var(--fi-border-subtle);
  border-left: 3px solid transparent;
  border-radius: var(--fi-radius-md);
  cursor: pointer;
  min-width: 0;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-row-item:hover {
  background: var(--fi-surface-hover);
  border-color: var(--fi-border-default);
}

.fi-root .fi-row-item[aria-pressed="true"] {
  background: var(--fi-surface-selected);
  border-color: var(--fi-accent-border);
  border-left-color: var(--fi-accent);
}

.fi-root .fi-matrix-seg {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 8px 10px;
  border-radius: var(--fi-radius-sm);
  border: 1px solid var(--fi-border-subtle);
  background: var(--fi-surface-secondary);
  text-align: left;
  cursor: pointer;
  min-width: 0;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    transform var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-matrix-seg:hover {
  background: var(--fi-surface-hover);
  border-color: var(--fi-border-strong);
  transform: translateY(-1px);
}

.fi-root .fi-break {
  overflow-wrap: anywhere;
  word-break: break-word;
}

.fi-root .fi-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: var(--fi-control-md);
  padding: 0 12px;
  border-radius: 8px;
  border: 1px solid transparent;
  font-size: var(--fi-text-xs);
  font-weight: 500;
  line-height: 1;
  white-space: nowrap;
  box-shadow: none;
  cursor: pointer;
  transition: background-color var(--fi-duration-fast) var(--fi-ease),
    border-color var(--fi-duration-fast) var(--fi-ease),
    color var(--fi-duration-fast) var(--fi-ease),
    transform var(--fi-duration-fast) var(--fi-ease);
}

.fi-root .fi-btn-sm {
  height: var(--fi-control-sm);
  padding: 0 10px;
  border-radius: 7px;
}

.fi-root .fi-btn:disabled {
  opacity: 0.48;
  cursor: not-allowed;
  pointer-events: none;
}

.fi-root .fi-btn:active:not(:disabled) {
  transform: translateY(0.5px);
}

.fi-root .fi-btn-primary {
  background: var(--fi-btn-primary-bg);
  color: var(--fi-btn-primary-fg);
  border-color: var(--fi-btn-primary-border);
}

.fi-root .fi-btn-primary:hover:not(:disabled) {
  background: var(--fi-btn-primary-hover);
  color: var(--fi-btn-primary-fg);
}

.fi-root .fi-btn-primary:active:not(:disabled) {
  background: var(--fi-btn-primary-active);
}

.fi-root .fi-btn-secondary {
  background: var(--fi-btn-secondary-bg);
  color: var(--fi-btn-secondary-fg);
  border-color: var(--fi-btn-secondary-border);
}

.fi-root .fi-btn-secondary:hover:not(:disabled) {
  background: var(--fi-btn-secondary-hover);
  color: var(--fi-btn-secondary-fg);
  border-color: var(--fi-border-strong);
}

.fi-root .fi-btn-secondary:active:not(:disabled) {
  background: var(--fi-btn-secondary-active);
}

.fi-root .fi-btn-quiet {
  background: transparent;
  color: var(--fi-btn-quiet-fg);
  border-color: transparent;
}

.fi-root .fi-btn-quiet:hover:not(:disabled) {
  background: var(--fi-btn-quiet-hover);
  color: var(--fi-text-primary);
}

.fi-root .fi-btn-quiet:active:not(:disabled) {
  background: var(--fi-btn-quiet-active);
}

.fi-root .fi-btn-alert {
  background: var(--fi-critical-soft);
  color: var(--fi-critical-text);
  border-color: var(--fi-critical-border);
}

.fi-root .fi-btn-alert:hover:not(:disabled) {
  background: color-mix(in srgb, var(--fi-critical) 20%, transparent);
  color: var(--fi-critical-text);
}

.fi-root .fi-btn:focus-visible {
  outline: none;
  box-shadow: var(--fi-focus-ring);
}

@media (prefers-reduced-motion: reduce) {
  .fi-root *,
  .fi-root *::before,
  .fi-root *::after {
    transition-duration: 0.01ms !important;
    animation-duration: 0.01ms !important;
  }
}
`
