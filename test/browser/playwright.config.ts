import { defineConfig } from '@playwright/test'

export default defineConfig({
  testDir: '.',
  testMatch: 'findings.spec.ts',
  use: { baseURL: 'http://127.0.0.1:19081', browserName: 'chromium' },
  webServer: {
    command: 'go run -tags browserfixture ./fixture',
    url: 'http://127.0.0.1:19081/api/rules',
    reuseExistingServer: false,
    gracefulShutdown: {signal: 'SIGTERM', timeout: 5000},
  },
})
