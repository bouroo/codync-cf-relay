import { cloudflareTest } from '@cloudflare/vitest-pool-workers'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.toml' },
      miniflare: {
        // The pool's bundled workerd trails wrangler's; pin to the newest date it supports.
        compatibilityDate: '2026-08-22',
        bindings: {
          // The authority every test signs for, and the token new enrollments need.
          CODYNC_PRIVATE_RELAY_PUBLIC_URL: 'https://relay.test',
          CODYNC_PRIVATE_RELAY_TOKEN: 'test-relay-token-1',
          // Small enough that the cap can be reached without the enrollment window.
          CODYNC_PRIVATE_RELAY_MAX_COMPUTERS: '4',
          CODYNC_PRIVATE_RELAY_ALIASES: 'https://relay-alias.test',
        },
      },
    }),
  ],
  test: { testTimeout: 20_000 },
})
