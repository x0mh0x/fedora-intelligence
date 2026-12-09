/**
 * Deterministic esbuild pipeline for Fedora Intelligence Hermes Desktop plugin.
 *
 * - Always runs `tsc --noEmit` first.
 * - Always builds into temporary `dist/plugin.js` first.
 * - Enforces exact 3-specifier external import allowlist (`@hermes/plugin-sdk`, `react`, `react/jsx-runtime`).
 * - Verifies `node --check` and zero forbidden constructs before optional `--promote` copy to `../desktop/plugin.js`.
 */

import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'esbuild'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ENTRY_FILE = path.join(__dirname, 'src', 'plugin.tsx')
const TEMP_DIR = path.join(__dirname, 'dist')
const TEMP_OUT = path.join(TEMP_DIR, 'plugin.js')
const TARGET_OUT = path.resolve(__dirname, '..', 'desktop', 'plugin.js')

const ALLOWED_EXTERNALS = new Set([
  '@hermes/plugin-sdk',
  'react',
  'react/jsx-runtime',
])

const promote = process.argv.includes('--promote')

function verifyBundleContract(bundlePath) {
  const source = fs.readFileSync(bundlePath, 'utf8')

  // 1. Check all ESM import specifiers strictly match allowlist
  const importMatches = [...source.matchAll(/\bfrom\s+['"]([^'"]+)['"]/g)]
  const specifiers = [...new Set(importMatches.map((m) => m[1]))]
  if (specifiers.length === 0) {
    throw new Error('Built bundle has no ESM imports; expected @hermes/plugin-sdk and react/jsx-runtime')
  }
  for (const spec of specifiers) {
    if (!ALLOWED_EXTERNALS.has(spec)) {
      throw new Error(`Disallowed external import specifier in built bundle: ${spec}`)
    }
  }

  // 2. Check zero dynamic imports, eval, raw fetch, or raw bridge access
  const forbidden = [
    ['dynamic import', /\bimport\s*\(/],
    ['eval', /(?<![\w$.])eval\s*\(/],
    ['new Function', /\bnew\s+Function\s*\(/],
    ['raw fetch', /(?<![\w$.])fetch\s*\(/],
    ['XMLHttpRequest', /\bXMLHttpRequest\b/],
    ['window.hermesDesktop', /\b(?:window|globalThis|self)\s*(?:\?\.|\.)\s*hermesDesktop\b/],
  ]
  for (const [label, regex] of forbidden) {
    if (regex.test(source)) {
      throw new Error(`Forbidden construct detected in built bundle: ${label}`)
    }
  }

  // 3. Syntax check with Node
  execFileSync(process.execPath, ['--check', bundlePath], { stdio: 'inherit' })

  const sizeBytes = fs.statSync(bundlePath).size
  return { specifiers, sizeBytes }
}

async function main() {
  // Step 1: Strict TypeScript check
  const tscBin = path.join(__dirname, 'node_modules', '.bin', 'tsc')
  execFileSync(tscBin, ['--noEmit'], { cwd: __dirname, stdio: 'inherit' })

  // Step 2: Deterministic single-file ESM bundle to temporary dist/plugin.js
  fs.mkdirSync(TEMP_DIR, { recursive: true })
  await build({
    entryPoints: [ENTRY_FILE],
    outfile: TEMP_OUT,
    bundle: true,
    format: 'esm',
    splitting: false,
    platform: 'browser',
    target: ['es2022', 'chrome124'],
    jsx: 'automatic',
    external: [...ALLOWED_EXTERNALS],
    legalComments: 'none',
    minify: false,
    banner: {
      js: [
        '// Fedora Intelligence — Hermes Desktop Plugin (M1-D1 Built Artifact)',
        '// Built deterministically from hermes-plugin/desktop-src via esbuild.',
        '// Strictly read-only. External imports ONLY: @hermes/plugin-sdk, react, react/jsx-runtime.',
      ].join('\n'),
    },
  })

  // Preserve exact M1-A manifest-parity marker in emitted single-file bundle
  const builtSrc = fs.readFileSync(TEMP_OUT, 'utf8')
  const normalizedSrc = builtSrc.replace(
    /\b(?:var|const)\s+PLUGIN_ID\s*=\s*"fedora-intelligence";/,
    "const PLUGIN_ID = 'fedora-intelligence';"
  )
  if (!normalizedSrc.includes("const PLUGIN_ID = 'fedora-intelligence';")) {
    throw new Error('Expected PLUGIN_ID declaration not found in esbuild output')
  }
  fs.writeFileSync(TEMP_OUT, normalizedSrc, 'utf8')

  // Step 3: Verify temporary bundle before anything else
  const { specifiers, sizeBytes } = verifyBundleContract(TEMP_OUT)
  console.log(
    `Built temporary bundle: ${path.relative(__dirname, TEMP_OUT)} (${sizeBytes} bytes, imports: ${specifiers.join(', ')})`
  )

  // Step 4: Promote only when explicitly requested
  if (promote) {
    fs.copyFileSync(TEMP_OUT, TARGET_OUT)
    console.log(`Promoted validated bundle -> ${TARGET_OUT} (${sizeBytes} bytes)`)
  }
}

main().catch((err) => {
  console.error('Build failed:', err instanceof Error ? err.message : err)
  process.exit(1)
})
