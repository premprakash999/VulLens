import { defineConfig, devices } from '@playwright/test';

const isCI = Boolean(process.env.CI);
const recordDemoVideo = process.env.PW_VIDEO === 'on';
// E2E tests run against the production build (`vite preview`) on their own port, so a local
// `npm run dev` on port 3000 is never picked up by `reuseExistingServer` by mistake: the dev server
// serves unbundled modules, which made bundle-level tests (e.g. the lazy PDF chunk) fail locally.
const E2E_PORT = 4173;
const E2E_URL = `http://127.0.0.1:${E2E_PORT}`;

export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  forbidOnly: isCI,
  retries: isCI ? 2 : 0,
  workers: isCI ? 2 : undefined,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
  ],
  outputDir: 'test-results',
  use: {
    baseURL: E2E_URL,
    viewport: { width: 1280, height: 720 },
    trace: isCI ? 'retain-on-failure' : 'on-first-retry',
    screenshot: 'only-on-failure',
    video: recordDemoVideo
      ? { mode: 'on', size: { width: 1280, height: 720 } }
      : { mode: 'retain-on-failure', size: { width: 1280, height: 720 } },
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: process.env.LIVE_SITE_URL
    ? undefined
    : {
        command: `npm run preview -- --host 127.0.0.1 --port ${E2E_PORT} --strictPort`,
        url: E2E_URL,
        reuseExistingServer: !isCI,
        timeout: 60_000,
      },
});
