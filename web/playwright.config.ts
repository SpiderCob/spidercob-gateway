import { defineConfig, devices } from '@playwright/test'

const port = process.env.GATEWAY_E2E_UI_PORT ?? '18099'
if (!/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535) {
  throw new Error('GATEWAY_E2E_UI_PORT must be an integer between 1 and 65535')
}
const baseURL = `http://127.0.0.1:${port}`

export default defineConfig({
  testDir: './e2e',
  workers: 1,
  reporter: 'list',
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  use: { baseURL },
  webServer: {
    command: 'bash ../automation/run-playwright-gateway.sh',
    env: { GATEWAY_E2E_UI_PORT: port },
    url: `${baseURL}/ui/`,
    timeout: 180_000,
    reuseExistingServer: false,
    gracefulShutdown: { signal: 'SIGTERM', timeout: 5000 },
  },
})
