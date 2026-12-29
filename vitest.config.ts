import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vitest/config'

const { version } = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'))

export default defineConfig({
  define: { __LV_VERSION__: JSON.stringify(version) },
  resolve: { alias: { '@': fileURLToPath(new URL('../bitsaver-webfrontend/src', import.meta.url)) } },
  test: { environment: 'node', include: ['test/**/*.test.ts'] },
})
