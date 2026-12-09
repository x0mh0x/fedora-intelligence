import { FI_DESIGN_STYLESHEET } from './tokens'

/**
 * Mounts plugin-scoped M1-D5 design tokens and semantic component styles strictly
 * beneath `.fi-root` via standard React JSX (zero core DOM manipulation).
 */
export function StyleSheet() {
  return <style data-fi-design-system="m1d5">{FI_DESIGN_STYLESHEET}</style>
}
