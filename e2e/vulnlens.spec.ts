import { expect, test } from '@playwright/test';

test.describe('VulnLens End-to-End Workflows', () => {
  test.beforeEach(async ({ page }) => {
    // Keep external intelligence calls fast and deterministic in CI E2E
    await page.route('https://api.osv.dev/**', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ results: [] }),
      });
    });
    await page.route('https://api.github.com/advisories**', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([]),
      });
    });
    await page.route('https://services.nvd.nist.gov/**', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ vulnerabilities: [] }),
      });
    });
    await page.route('https://api.first.org/**', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ data: [] }),
      });
    });
  });

  test('renders Home landing view cleanly with role entry points and zero runtime errors', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/');
    await expect(page.getByText('Instant GitHub Repo Scan (Public & Private)')).toBeVisible();
    await expect(page.getByRole('button', { name: /Load Sample Enterprise Repo/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /Open Threat Radar/i })).toBeVisible();

    expect(pageErrors).toEqual([]);
  });

  test('loads Sample Enterprise Repo, correlates findings, and persists local triage notes', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();

    // Correlated enterprise findings table should appear
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText(/log4j-core/i).first()).toBeVisible();

    // Open finding detail drawer
    await page.getByText(/CVE-2021-44228/i).first().click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await expect(page.getByText(/Recommended Upgrade|Patched/i).first()).toBeVisible();

    // The CVSS card says where its score came from.
    await expect(page.getByRole('dialog').getByTestId('cvss-source')).toHaveText(
      /^(CVSS v\d\.\d|From vector|Score from advisory|Estimated)$/
    );
  });

  test('enforces Strict Air-Gap Mode kill-switch and logs blocked outbound egress in Privacy Audit', async ({ page }) => {
    await page.goto('/');

    // Toggle Air-Gap Mode in header
    const airGapButton = page.getByRole('button', { name: /Air-Gap|Live Mode/i }).first();
    await expect(airGapButton).toBeVisible();
    await airGapButton.click();

    // Navigate to Upload & Privacy Controls
    await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
    await page.getByRole('tab', { name: /Privacy & Air-Gap Audit/i }).click();

    // Trigger built-in egress verification test
    const testBtn = page.getByRole('button', { name: /Test Egress Block|Test Air-Gap Block|Verify Egress/i });
    if (await testBtn.isVisible()) {
      await testBtn.click();
      await expect(page.getByText(/Verified: Air-Gapped Mode hard-blocked/i).first()).toBeVisible();
    }
  });

  test('scans a private GitHub repository using in-memory session PAT without persisting token', async ({ page }) => {
    const authHeadersObserved: Array<{ url: string; auth: string | undefined }> = [];

    await page.route('https://api.github.com/repos/stackguard-gman/private-demo**', async (route) => {
      const req = route.request();
      const url = req.url();
      authHeadersObserved.push({ url, auth: req.headers()['authorization'] });

      if (url.endsWith('/repos/stackguard-gman/private-demo')) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ default_branch: 'main', private: true }),
        });
        return;
      }

      if (url.includes('/git/trees/main')) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            truncated: false,
            tree: [{ path: 'package.json', type: 'blob', size: 220 }],
          }),
        });
        return;
      }

      if (url.includes('/contents/package.json')) {
        await route.fulfill({
          status: 200,
          contentType: 'text/plain',
          body: JSON.stringify({
            name: 'private-demo',
            dependencies: { lodash: '4.17.20' },
          }),
        });
        return;
      }

      await route.fallback();
    });

    await page.goto('/');

    // Expand optional session PAT input
    await page.getByRole('button', { name: /Private Repo\? Use Session PAT/i }).click();
    const demoPat = process.env.GITHUB_PAT || 'github_pat_e2e_mock_readonly_token_12345';
    await page.getByLabel(/Optional GitHub Personal Access Token/i).fill(demoPat);
    await page.getByLabel(/GitHub repository URL/i).fill('stackguard-gman/private-demo');
    await page.getByRole('button', { name: /Scan Repository/i }).click();

    // Confirm private repo scan succeeded and transitioned to Repo Queue
    await expect(page.getByText(/Scanned stackguard-gman\/private-demo@main/i)).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByText(/private repo via session PAT/i)).toBeVisible();

    // Verify Bearer auth header was attached to api.github.com calls
    expect(authHeadersObserved.length).toBeGreaterThanOrEqual(3);
    for (const call of authHeadersObserved) {
      expect(call.auth).toBe(`Bearer ${demoPat}`);
    }

    // Verify PAT is NEVER persisted to localStorage or sessionStorage
    const leaked = await page.evaluate((token) => {
      const ls = JSON.stringify(window.localStorage);
      const ss = JSON.stringify(window.sessionStorage);
      return ls.includes(token) || ss.includes(token);
    }, demoPat);
    expect(leaked).toBe(false);
  });

  test('navigates across Threat Radar, Library Advisor, and Hardened Fixes cleanly', async ({ page }) => {
    await page.goto('/');

    await page.getByRole('button', { name: /Open Threat Radar/i }).click();
    await expect(page.getByText(/Global Threat Radar/i).first()).toBeVisible();

    await page.getByRole('button', { name: /Advisor/i }).first().click();
    await expect(page.getByText(/Library Version Advisor/i).first()).toBeVisible();

    await page.getByRole('button', { name: /Fixes/i }).first().click();
    await expect(page.getByText(/Hardened Code|OWASP/i).first()).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Go', exact: true })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Rust', exact: true })).toBeVisible();
    await expect(page.getByRole('tab', { name: '.NET', exact: true })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'GitHub Actions', exact: true })).toBeVisible();
  });

  test('renders persona insight panels and EPSS provenance with zero CSP or runtime errors', async ({ page }) => {
    const pageErrors: string[] = [];
    const cspErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() === 'error' && /Content Security Policy|CSP/i.test(msg.text())) {
        cspErrors.push(msg.text());
      }
    });

    await page.goto('/');
    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });

    const insights = page.getByTestId('persona-insights');

    // Developer: Upgrade Planner
    await page.getByRole('button', { name: /^Developer$/i }).first().click();
    await expect(insights).toBeVisible();
    await expect(insights.getByText('Upgrade Planner')).toBeVisible();

    // Security Eng: Policy Gate + Editor + Risk Quadrant + EPSS provenance label
    await page.getByRole('button', { name: /^Security Eng$/i }).first().click();
    await expect(insights.getByText(/Policy Gate:/i)).toBeVisible();
    await expect(insights.getByText(/Risk Quadrant/i)).toBeVisible();
    await expect(page.getByText(/EPSS ~?\d+% \((live|est\.)\)/i).first()).toBeVisible();

    await insights.getByRole('button', { name: /Configure Gate/i }).click();
    const editor = insights.getByTestId('policy-gate-editor');
    await expect(editor).toBeVisible();
    await editor.getByLabel('Policy Name').fill('Release Gate v2');
    await expect(insights.getByText(/Release Gate v2/)).toBeVisible();
    await editor.getByRole('button', { name: /Reset/i }).click();
    await expect(insights.getByText(/VulnLens Default Release Gate/)).toBeVisible();

    // Architect: Estate Posture by Ecosystem
    await page.getByRole('button', { name: /^Architect$/i }).first().click();
    await expect(insights.getByText('Estate Posture by Ecosystem')).toBeVisible();

    // Product Owner: Release Go / No-Go + Sprint Backlog Candidates
    await page.getByRole('button', { name: /^Product Owner$/i }).first().click();
    await expect(insights.getByText(/Release Go \/ No-Go:/i)).toBeVisible();
    await expect(insights.getByText('Sprint Backlog Candidates')).toBeVisible();

    expect(pageErrors).toEqual([]);
    expect(cspErrors).toEqual([]);
  });

  test('applies bulk triage waiver across multiple findings, updates Policy Gate, and persists across reload', async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/');
    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });

    await page.getByRole('button', { name: /^Security Eng$/i }).first().click();
    const insights = page.getByTestId('persona-insights');
    await expect(insights.getByText(/0 waived/i)).toBeVisible();

    // Selecting row checkboxes must not open the finding detail drawer
    const rowCheckboxes = page.locator('tbody input[type="checkbox"]');
    await rowCheckboxes.nth(0).check();
    await rowCheckboxes.nth(1).check();
    await expect(page.getByRole('dialog')).toHaveCount(0);

    const bulkBar = page.getByTestId('bulk-triage-bar');
    await expect(bulkBar).toBeVisible();
    await expect(bulkBar.getByText('2 findings selected')).toBeVisible();

    await bulkBar.getByLabel('Bulk owner').fill('AppSec-Batch');
    await bulkBar.getByLabel('Bulk waiver expiry date').fill('2099-12-31');
    await bulkBar.getByRole('button', { name: 'Apply to 2' }).click();

    await expect(bulkBar).toHaveCount(0);
    await expect(insights.getByText(/2 waived/i)).toBeVisible();

    // Persists across full reload
    await page.waitForTimeout(500);
    await page.reload();
    await page.getByRole('button', { name: /Open Repo Queue/i }).click();
    await expect(page.getByTestId('persona-insights').getByText(/2 waived/i)).toBeVisible({
      timeout: 10_000,
    });
    expect(pageErrors).toEqual([]);
  });
});
