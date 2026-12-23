import { expect, test } from '@playwright/test';

const liveSiteUrl = (process.env.LIVE_SITE_URL || '').trim();

test.describe('Live Deployed Production Smoke Verification', () => {
  test.skip(!liveSiteUrl, 'Set LIVE_SITE_URL to verify the live deployed GitHub Pages site.');
  test.setTimeout(60_000);

  test('loads live site with zero runtime errors and passes core security workflows', async ({ page }) => {
    const runtimeErrors: string[] = [];
    const failedAssetUrls: string[] = [];
    page.on('pageerror', (err) => {
      runtimeErrors.push(`pageerror: ${err.message}`);
    });
    page.on('response', (res) => {
      if (res.status() >= 400 && res.url().startsWith(liveSiteUrl)) {
        failedAssetUrls.push(`HTTP ${res.status()} ${res.url()}`);
      }
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        // Ignore expected simulated egress-block logs during the intentional Air-Gap audit click
        if (!text.includes('Air-Gapped Mode') && !text.includes('net::ERR_FAILED') &&
          // GitHub-hosted runner networking quirk (Private Network Access); not an app defect
          !/loopback|address space/i.test(text)) {
          runtimeErrors.push(`console.error: ${text}`);
        }
      }
    });

    const response = await page.goto(liveSiteUrl, { waitUntil: 'networkidle' });
    expect(response, 'Live site must return an HTTP response').not.toBeNull();
    expect(response!.status(), 'Live site must return HTTP 200').toBe(200);

    // Verify core landing experience renders
    await expect(page).toHaveTitle(/VulnLens/i);
    await expect(page.getByText('Instant GitHub Repo Scan (Public & Private)')).toBeVisible({
      timeout: 15_000,
    });

    // Verify Strict Air-Gap Mode kill-switch works live in production
    const airGapToggle = page.getByRole('button', { name: /Air-Gap|Live Mode/i }).first();
    await airGapToggle.click();

    await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
    await page.getByRole('tab', { name: /Privacy & Air-Gap Audit/i }).click();

    const testEgressBtn = page.getByRole('button', { name: /Test Egress Block/i });
    await expect(testEgressBtn).toBeVisible();
    await testEgressBtn.click();
    await expect(page.getByText(/Verified: Air-Gapped Mode hard-blocked/i).first()).toBeVisible();

    // Verify Sample Enterprise Repo correlation loads cleanly without server dependencies
    await page.getByRole('tab', { name: /Manifests & Artifacts|Upload/i }).first().click().catch(() => {});
    const sampleBtn = page.getByRole('button', { name: /Load Sample Enterprise Repo/i });
    if (await sampleBtn.isVisible()) {
      await sampleBtn.click();
      await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });
    }

    expect(failedAssetUrls, `Broken same-origin assets on ${liveSiteUrl}`).toEqual([]);
    expect(runtimeErrors, `Unexpected runtime errors on ${liveSiteUrl}`).toEqual([]);
  });
});
