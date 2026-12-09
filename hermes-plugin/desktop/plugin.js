// Fedora Intelligence — Hermes Desktop Plugin (M1-A Strictly Minimal Proof)
// Plain ESM loaded uncompiled by Hermes Desktop (@hermes/plugin-sdk contract).
// Allowed imports ONLY: @hermes/plugin-sdk, react, react/jsx-runtime.

import {
  Badge,
  Button,
  ROUTES_AREA,
  SIDEBAR_NAV_AREA,
  Separator,
  StatusDot,
  atom,
  host,
  useQuery,
  useValue
} from '@hermes/plugin-sdk'
import { jsx, jsxs } from 'react/jsx-runtime'

const PLUGIN_ID = 'fedora-intelligence'
const ROUTE_PATH = '/fedora-intelligence'
const PROBE_EVENT_NAME = `plugin.${PLUGIN_ID}.probe.tick`

const INITIAL_LIVE_STATE = {
  socketCount: 0,
  eventBusCount: 0,
  lastSeq: null,
  lastTimestamp: null,
  lastSource: 'none'
}

const $liveState = atom(INITIAL_LIVE_STATE)

function isBackendDisabledError(error) {
  if (!error) return false
  const msg = String(error?.message ?? error)
  return msg.includes('404') || msg.toLowerCase().includes('not found')
}

function FedoraIntelligenceProofPage({ ctx }) {
  const gatewayState = useValue(host.state.gateway)
  const live = useValue($liveState)

  const pingQuery = useQuery({
    queryKey: [ctx.source, 'm1a-ping'],
    queryFn: () => ctx.rest('/ping'),
    refetchInterval: 15000,
    retry: false
  })

  const backendDisabled = pingQuery.isError && isBackendDisabledError(pingQuery.error)
  const apiConnected = Boolean(pingQuery.data?.ok)
  const totalLiveEvents = live.socketCount + live.eventBusCount

  const statusTone = apiConnected ? 'good' : backendDisabled ? 'warn' : pingQuery.isError ? 'bad' : 'muted'
  const statusLabel = apiConnected
    ? 'Connected (Read-Only)'
    : backendDisabled
      ? 'Backend Gate Disabled (404)'
      : pingQuery.isPending
        ? 'Checking API...'
        : 'API Unreachable'

  return jsxs('div', {
    className: 'mx-auto flex h-full w-full max-w-3xl flex-col gap-5 p-6 text-sm',
    children: [
      jsxs('div', {
        className: 'flex items-start justify-between gap-4',
        children: [
          jsxs('div', {
            className: 'flex flex-col gap-1',
            children: [
              jsxs('div', {
                className: 'flex items-center gap-2',
                children: [
                  jsx('h1', {
                    className: 'text-base font-semibold text-(--ui-text-primary)',
                    children: 'Fedora Intelligence'
                  }),
                  jsx(Badge, { variant: 'default', children: 'M1-A Proof' }),
                  jsx(Badge, { variant: 'default', children: 'Read-Only' })
                ]
              }),
              jsx('p', {
                className: 'text-xs text-(--ui-text-tertiary)',
                children: 'Minimal native Hermes Desktop Unified Plugin integration proof (zero Hermes core modifications).'
              })
            ]
          }),
          jsx(Button, {
            variant: 'default',
            onClick: () => void pingQuery.refetch(),
            children: pingQuery.isFetching ? 'Refreshing...' : 'Refresh Ping'
          })
        ]
      }),
      jsx(Separator, {}),
      jsxs('div', {
        className: 'grid grid-cols-1 gap-3 sm:grid-cols-2',
        children: [
          jsxs('div', {
            className: 'flex flex-col gap-2 rounded-lg border border-(--ui-border) p-4',
            children: [
              jsxs('div', {
                className: 'flex items-center justify-between',
                children: [
                  jsx('span', {
                    className: 'text-xs font-medium text-(--ui-text-secondary)',
                    children: 'Authenticated Plugin API'
                  }),
                  jsxs('span', {
                    className: 'flex items-center gap-1.5 text-xs text-(--ui-text-primary)',
                    children: [jsx(StatusDot, { tone: statusTone }), statusLabel]
                  })
                ]
              }),
              jsx('div', {
                className: 'text-xs text-(--ui-text-tertiary)',
                children: `Endpoint: GET /api/plugins/${PLUGIN_ID}/ping`
              }),
              apiConnected
                ? jsx('div', {
                    className: 'font-mono text-xs text-(--ui-text-secondary)',
                    children: `v${pingQuery.data.version} · mode=${pingQuery.data.mode} · ${pingQuery.data.timestamp}`
                  })
                : backendDisabled
                  ? jsx('div', {
                      className: 'text-xs text-(--ui-text-secondary)',
                      children: 'Enable the Python plugin half via `hermes plugins enable fedora-intelligence` and restart `hermes-gateway.service`.'
                    })
                  : pingQuery.isError
                    ? jsx('div', {
                        className: 'text-xs text-(--ui-text-secondary)',
                        children: String(pingQuery.error?.message ?? pingQuery.error)
                      })
                    : null
            ]
          }),
          jsxs('div', {
            className: 'flex flex-col gap-2 rounded-lg border border-(--ui-border) p-4',
            children: [
              jsxs('div', {
                className: 'flex items-center justify-between',
                children: [
                  jsx('span', {
                    className: 'text-xs font-medium text-(--ui-text-secondary)',
                    children: 'Live Server-Push Events'
                  }),
                  jsxs('span', {
                    className: 'flex items-center gap-1.5 text-xs text-(--ui-text-primary)',
                    children: [
                      jsx(StatusDot, { tone: totalLiveEvents > 0 ? 'good' : 'muted' }),
                      totalLiveEvents > 0 ? `${totalLiveEvents} received` : 'Waiting for tick...'
                    ]
                  })
                ]
              }),
              jsx('div', {
                className: 'font-mono text-xs text-(--ui-text-secondary)',
                children: `socket=${live.socketCount} · eventBus=${live.eventBusCount} · seq=${live.lastSeq ?? '-'}`
              }),
              jsx('div', {
                className: 'text-xs text-(--ui-text-tertiary)',
                children: live.lastTimestamp
                  ? `Last (${live.lastSource}): ${live.lastTimestamp}`
                  : `Gateway state: ${String(gatewayState)}`
              })
            ]
          })
        ]
      })
    ]
  })
}

export default {
  id: PLUGIN_ID,
  name: 'Fedora Intelligence',
  register(ctx) {
    $liveState.set(INITIAL_LIVE_STATE)

    const recordTick = (source, payload) => {
      const current = $liveState.get()
      $liveState.set({
        socketCount: current.socketCount + (source === 'socket' ? 1 : 0),
        eventBusCount: current.eventBusCount + (source === 'event-bus' ? 1 : 0),
        lastSeq: payload?.seq ?? current.lastSeq,
        lastTimestamp: payload?.timestamp ?? current.lastTimestamp,
        lastSource: source
      })
    }

    const stopSocket = ctx.socket('/events', (frame) => {
      if (frame && frame.type === 'probe.tick') {
        recordTick('socket', frame)
      }
    })

    const stopEventBus = ctx.onEvent(PROBE_EVENT_NAME, (evt) => {
      const payload = evt?.payload ?? evt
      recordTick('event-bus', payload)
    })

    ctx.registerMany([
      {
        id: 'nav',
        area: SIDEBAR_NAV_AREA,
        data: {
          path: ROUTE_PATH,
          label: 'Fedora Intelligence',
          codicon: 'shield'
        }
      },
      {
        id: 'page',
        area: ROUTES_AREA,
        data: { path: ROUTE_PATH },
        render: () => jsx(FedoraIntelligenceProofPage, { ctx })
      }
    ])

    ctx.onDispose(() => {
      stopSocket()
      stopEventBus()
      $liveState.set(INITIAL_LIVE_STATE)
    })
  }
}
