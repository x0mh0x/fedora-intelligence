/**
 * Compiles `test/m1d1.test.tsx` with esbuild (aliasing `@hermes/plugin-sdk` -> `test/sdk-mock.tsx`)
 * and runs it under Node's built-in `node --test` runner.
 */

import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, '..')
const DIST_DIR = path.join(ROOT, 'dist')
const TEST_BUNDLE = path.join(DIST_DIR, 'm1d1.test.mjs')

async function main() {
  fs.mkdirSync(DIST_DIR, { recursive: true })
  await build({
    entryPoints: [path.join(__dirname, 'm1d1.test.tsx')],
    outfile: TEST_BUNDLE,
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node22',
    jsx: 'automatic',
    alias: {
      '@hermes/plugin-sdk': path.join(__dirname, 'sdk-mock.tsx'),
    },
    external: ['node:*', 'react', 'react/jsx-runtime', 'react-dom/server'],
  })

  execFileSync(process.execPath, ['--test', TEST_BUNDLE], { stdio: 'inherit' })
}

main().catch((err) => {
  console.error('Test runner failed:', err)
  process.exit(1)
})
