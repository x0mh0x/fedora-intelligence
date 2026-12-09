/**
 * Compiles `test/m1d1.test.tsx` and `test/m1d2.test.tsx` with esbuild
 * (aliasing `@hermes/plugin-sdk` -> `test/sdk-mock.tsx`) and runs them under
 * Node's built-in `node --test` runner.
 */

import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, '..')
const DIST_DIR = path.join(ROOT, 'dist')

const TEST_FILES = ['m1d1.test.tsx', 'm1d2.test.tsx', 'm1d3.test.tsx', 'm1d5.test.tsx']

async function main() {
  fs.mkdirSync(DIST_DIR, { recursive: true })
  const bundles = []

  for (const file of TEST_FILES) {
    const outFile = path.join(DIST_DIR, file.replace(/\.tsx$/, '.mjs'))
    await build({
      entryPoints: [path.join(__dirname, file)],
      outfile: outFile,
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
    bundles.push(outFile)
  }

  execFileSync(process.execPath, ['--test', ...bundles], { stdio: 'inherit' })
}

main().catch((err) => {
  console.error('Test runner failed:', err)
  process.exit(1)
})
