/**
 * Fedora Intelligence — Hermes Desktop Unified Plugin Entry Point (M1-D1).
 *
 * Preserves the exact verified M1-A registration contract:
 * - Single sidebar entry (`SIDEBAR_NAV_AREA`, `/fedora-intelligence`, `shield`).
 * - Single route (`ROUTES_AREA`, `/fedora-intelligence`).
 * - Live read-only server-push subscriptions (`ctx.socket('/events')` + `ctx.onEvent`).
 * - Clean teardown inside `ctx.onDispose()`.
 */

import { ROUTES_AREA, SIDEBAR_NAV_AREA, type PluginContext } from '@hermes/plugin-sdk'
import { recordLiveTick, resetPluginState } from './state/navigation'
import { IntelligenceShell } from './views/IntelligenceShell'

const PLUGIN_ID = 'fedora-intelligence'
const ROUTE_PATH = '/fedora-intelligence'
const PROBE_EVENT_NAME = `plugin.${PLUGIN_ID}.probe.tick`

export default {
  id: PLUGIN_ID,
  name: 'Fedora Intelligence',
  register(ctx: PluginContext) {
    resetPluginState()

    const stopSocket = ctx.socket('/events', (frame) => {
      if (
        typeof frame === 'object' &&
        frame !== null &&
        (frame as { type?: unknown }).type === 'probe.tick'
      ) {
        recordLiveTick('socket', frame as { seq?: unknown; timestamp?: unknown })
      }
    })

    const stopEventBus = ctx.onEvent(PROBE_EVENT_NAME, (evt) => {
      const payload =
        typeof evt === 'object' && evt !== null && 'payload' in evt
          ? (evt as { payload?: { seq?: unknown; timestamp?: unknown } }).payload
          : (evt as { seq?: unknown; timestamp?: unknown } | null)
      recordLiveTick('event-bus', payload)
    })

    ctx.registerMany([
      {
        id: 'nav',
        area: SIDEBAR_NAV_AREA,
        data: {
          path: ROUTE_PATH,
          label: 'Fedora Intelligence',
          codicon: 'shield',
        },
      },
      {
        id: 'page',
        area: ROUTES_AREA,
        data: { path: ROUTE_PATH },
        render: () => <IntelligenceShell ctx={ctx} />,
      },
    ])

    ctx.onDispose(() => {
      stopSocket()
      stopEventBus()
      resetPluginState()
    })
  },
}
