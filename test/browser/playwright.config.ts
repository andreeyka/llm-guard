import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: '.',
  testMatch: 'findings.spec.ts',
  // Wider than 1280px: narrower layouts hide the processing-time column.
  use: { baseURL: 'http://127.0.0.1:19081', browserName: 'chromium', viewport: { width: 1440, height: 900 } },
  webServer: {
    command: 'go run ./fixture',
    url: 'http://127.0.0.1:19081/',
    reuseExistingServer: false,
    gracefulShutdown: {signal: 'SIGTERM', timeout: 5000},
  },
})
