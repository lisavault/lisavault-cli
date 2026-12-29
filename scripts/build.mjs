// One self-contained file: dist/lisavault.mjs. The crypto comes from the web app's
// src/lib/crypto (resolved through tsconfig "paths"), so there is no separate copy of it.
import { build } from 'esbuild'
import { chmodSync, readFileSync } from 'node:fs'

const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

await build({
  entryPoints: ['src/main.ts'],
  outfile: 'dist/lisavault.mjs',
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'esm',
  tsconfig: 'tsconfig.json',
  banner: { js: '#!/usr/bin/env node' },
  // Bundled MIT code (hash-wasm, @noble/*) must carry its licence notices when redistributed.
  legalComments: 'external',
  define: { __LV_VERSION__: JSON.stringify(version) },
  logLevel: 'warning',
})
chmodSync('dist/lisavault.mjs', 0o755)
console.log('built dist/lisavault.mjs')
