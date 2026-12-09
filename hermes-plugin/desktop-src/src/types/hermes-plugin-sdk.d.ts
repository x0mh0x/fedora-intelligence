/**
 * Ambient TypeScript declarations for the verified live subset of `@hermes/plugin-sdk`.
 *
 * Declares ONLY the exact exports verified in M1-A `hermes-plugin/desktop/plugin.js`
 * so `tsc --noEmit` prevents accidentally referencing unverified SDK APIs.
 */
declare module '@hermes/plugin-sdk' {
  import type { ReactNode } from 'react'

  export const SIDEBAR_NAV_AREA: string
  export const ROUTES_AREA: string

  export interface Atom<T> {
    get(): T
    set(value: T): void
    subscribe?(listener: (value: T) => void): () => void
  }

  export function atom<T>(initialValue: T): Atom<T>
  export function useValue<T>(source: Atom<T>): T

  export interface QueryOptions<TData> {
    queryKey: readonly unknown[]
    queryFn: () => Promise<TData>
    refetchInterval?: number | false
    staleTime?: number
    retry?: boolean | number
    enabled?: boolean
  }

  export interface QueryResult<TData> {
    data: TData | undefined
    error: unknown
    isPending: boolean
    isError: boolean
    isFetching: boolean
    refetch: () => Promise<unknown>
  }

  export function useQuery<TData = unknown>(options: QueryOptions<TData>): QueryResult<TData>

  export interface PluginContribution {
    id: string
    area: string
    data: Record<string, unknown>
    render?: () => ReactNode
  }

  export interface PluginContext {
    source: string
    rest: (path: string) => Promise<unknown>
    socket: (path: string, onFrame: (frame: unknown) => void) => () => void
    onEvent: (eventName: string, onEvent: (evt: unknown) => void) => () => void
    registerMany: (contributions: PluginContribution[]) => void
    onDispose: (cleanup: () => void) => void
  }

  export const host: {
    state: {
      gateway: Atom<unknown>
    }
  }

  export interface BadgeProps {
    variant?: string
    className?: string
    children?: ReactNode
  }
  export function Badge(props: BadgeProps): ReactNode

  export interface ButtonProps {
    variant?: string
    disabled?: boolean
    className?: string
    onClick?: () => void
    children?: ReactNode
  }
  export function Button(props: ButtonProps): ReactNode

  export interface SeparatorProps {
    className?: string
  }
  export function Separator(props: SeparatorProps): ReactNode

  export interface StatusDotProps {
    tone: 'good' | 'warn' | 'bad' | 'muted'
    className?: string
  }
  export function StatusDot(props: StatusDotProps): ReactNode
}
