/**
 * Minimal in-memory mock of `@hermes/plugin-sdk` used exclusively during offline
 * Node TSX component rendering tests (`node --test`). Never bundled into `plugin.js`.
 */

import type { ReactNode } from 'react'

export const SIDEBAR_NAV_AREA = 'sidebar-nav'
export const ROUTES_AREA = 'routes'

export interface Atom<T> {
  get(): T
  set(value: T): void
}

export function atom<T>(initialValue: T): Atom<T> {
  let value = initialValue
  return {
    get: () => value,
    set: (next: T) => {
      value = next
    },
  }
}

export function useValue<T>(source: Atom<T>): T {
  return source.get()
}

export const host = {
  state: {
    gateway: atom<unknown>('connected'),
  },
}

export interface MockQueryEntry {
  data?: unknown
  error?: unknown
  isPending?: boolean
  isError?: boolean
  isFetching?: boolean
}

export interface MockQueryCall {
  queryKey: readonly unknown[]
  enabled?: boolean
  refetchInterval?: number | false
}

const mockQueryStore = new Map<string, MockQueryEntry>()
const recordedQueryCalls: MockQueryCall[] = []

export function __setMockQuery(keyPart: string, entry: MockQueryEntry): void {
  mockQueryStore.set(keyPart, entry)
}

export function __getRecordedQueries(): readonly MockQueryCall[] {
  return recordedQueryCalls
}

export function __clearMockQueries(): void {
  mockQueryStore.clear()
  recordedQueryCalls.length = 0
}

export function useQuery<TData = unknown>(options: {
  queryKey: readonly unknown[]
  queryFn: () => Promise<TData>
  enabled?: boolean
  refetchInterval?: number | false
}) {
  recordedQueryCalls.push({
    queryKey: options.queryKey,
    enabled: options.enabled,
    refetchInterval: options.refetchInterval,
  })
  const fullKey = options.queryKey.slice(1).map(String).join(':')
  const shortKey = String(options.queryKey[1] ?? options.queryKey[0] ?? '')
  const entry = mockQueryStore.get(fullKey) ?? mockQueryStore.get(shortKey)
  return {
    data: entry?.data as TData | undefined,
    error: entry?.error ?? null,
    isPending: entry?.isPending ?? false,
    isError: entry?.isError ?? Boolean(entry?.error),
    isFetching: entry?.isFetching ?? false,
    refetch: async () => entry?.data,
  }
}

export function Badge({ children, className }: { variant?: string; className?: string; children?: ReactNode }) {
  return <span data-sdk="Badge" className={className}>{children}</span>
}

export function Button({
  children,
  variant,
  disabled,
  className,
}: {
  variant?: string
  disabled?: boolean
  className?: string
  onClick?: () => void
  children?: ReactNode
}) {
  return (
    <button
      type="button"
      data-sdk="Button"
      data-variant={variant}
      disabled={disabled}
      className={className}
    >
      {children}
    </button>
  )
}

export function Separator({ className }: { className?: string }) {
  return <hr data-sdk="Separator" className={className} />
}

export function StatusDot({ tone, className }: { tone: string; className?: string }) {
  return <span data-sdk="StatusDot" data-tone={tone} className={className} />
}
