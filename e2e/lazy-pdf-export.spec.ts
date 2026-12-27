import { expect, test } from '@playwright/test';

/**
 * Guards the bundle split: the ~790 kB jsPDF chunk must not be downloaded on page load,
 * and must still load correctly on demand when an executive PDF is exported.
 */
test.describe('Lazy PDF export', () => {
  test.beforeEach(async ({ page }) => {
    for (const pattern of [
      'https://api.osv.dev/**',
      'https://api.github.com/advisories**',
      'https://services.nvd.nist.gov/**',
      'https://api.first.org/**',
    ]) {
      await page.route(pattern, (route) =>
        route.fulfill({ status: 200, contentType: 'application/json', body: '{}' })
      );
    }
  });

  test('does not fetch the PDF chunk on load and loads it on export', async ({ page }) => {
    const pdfChunkRequests: string[] = [];
    page.on('request', (req) => {
      if (/\/assets\/vendor-pdf-[^/]+\.js$/.test(req.url())) pdfChunkRequests.push(req.url());
    });
    const pageErrors: string[] = [];
    page.on('pageerror', (err) => pageErrors.push(err.message));

    await page.goto('/');
    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });
    await page.waitForLoadState('networkidle');

    expect(pdfChunkRequests, 'PDF library must not load before it is needed').toEqual([]);

    const downloadPromise = page.waitForEvent('download', { timeout: 30_000 });
    await page.getByRole('button', { name: /^Export$/i }).click();
    await page.getByRole('menuitem', { name: /Executive Report \(\.pdf\)/i }).click();
    const download = await downloadPromise;

    expect(download.suggestedFilename()).toMatch(/\.pdf$/i);
    expect(pdfChunkRequests.length, 'PDF library loads on demand').toBeGreaterThan(0);
    expect(pageErrors).toEqual([]);
  });
});
