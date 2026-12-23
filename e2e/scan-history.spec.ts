import { expect, test } from '@playwright/test';

test('Engineering Manager view displays Posture Diff & Scan History and updates live on subsequent manifest upload', async ({
  page,
}) => {
  // Stub external feeds for deterministic CI runs
  await page.route('https://api.osv.dev/**', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ results: [] }) })
  );
  await page.route('https://api.github.com/advisories**', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([]) })
  );
  await page.route('https://services.nvd.nist.gov/**', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ vulnerabilities: [] }) })
  );
  await page.route('https://api.first.org/**', (route) =>
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ data: [] }) })
  );

  await page.goto('/');

  // Toggle into Strict Air-Gap Mode so bundled offline advisories drive correlation deterministically
  await page.getByRole('button', { name: /Air-Gap|Live Mode/i }).first().click();

  // Upload baseline manifest (lodash 4.17.20 -> CVE-2021-23337)
  await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
  await page
    .locator('input[type="file"]')
    .first()
    .setInputFiles({
      name: 'package-lock.json',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          name: 'baseline-app',
          lockfileVersion: 3,
          packages: {
            '': { name: 'baseline-app', version: '1.0.0' },
            'node_modules/lodash': { version: '4.17.20' },
          },
        })
      ),
    });

  // Navigate to Repo Queue and switch to Engineering Manager persona
  await page.getByRole('button', { name: /Repo|Workbench|Findings/i }).first().click();
  await page.getByRole('button', { name: /Manager/i }).first().click();

  const trendPanel = page.getByTestId('posture-trend-panel');
  await expect(trendPanel).toBeVisible();
  await expect(trendPanel).toContainText(/Posture Diff & Scan History/i);
  await expect(trendPanel).toContainText(/1 saved snapshot/i, { timeout: 8_000 });

  // Upload second manifest: lodash patched to 4.17.21 (−1 Fixed), minimist 1.2.5 added (+1 New)
  await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
  await page
    .locator('input[type="file"]')
    .first()
    .setInputFiles({
      name: 'package-lock.json',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          name: 'baseline-app',
          lockfileVersion: 3,
          packages: {
            '': { name: 'baseline-app', version: '1.0.0' },
            'node_modules/lodash': { version: '4.17.21' },
            'node_modules/minimist': { version: '1.2.5' },
          },
        })
      ),
    });

  await page.getByRole('button', { name: /Repo|Workbench|Findings/i }).first().click();
  const diffBadges = page.getByTestId('posture-diff-badges');
  await expect(diffBadges).toBeVisible({ timeout: 8_000 });
  await expect(diffBadges).toContainText('+1');
  await expect(diffBadges).toContainText('−1');
  await expect(trendPanel).toContainText(/2 saved snapshots/i, { timeout: 8_000 });
});
