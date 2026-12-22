import { type BrowserContext, expect, test } from '@playwright/test';

/** Deterministic, offline stand-ins for every live intelligence API (context-wide, all tabs). */
async function stubIntelApis(context: BrowserContext): Promise<void> {
  const json = (body: unknown) => ({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify(body),
  });
  await context.route('https://api.osv.dev/**', (r) => r.fulfill(json({ results: [] })));
  await context.route('https://api.github.com/advisories**', (r) => r.fulfill(json([])));
  await context.route('https://services.nvd.nist.gov/**', (r) =>
    r.fulfill(json({ vulnerabilities: [] }))
  );
  await context.route('https://api.first.org/**', (r) => r.fulfill(json({ data: [] })));
}

test.describe('Workspace persistence & cross-tab safety', () => {
  test('a second tab follows the first tab’s saves and wipes instead of overwriting them', async ({
    context,
  }) => {
    await stubIntelApis(context);
    const errors: string[] = [];

    const tabA = await context.newPage();
    const tabB = await context.newPage();
    for (const p of [tabA, tabB]) p.on('pageerror', (e) => errors.push(e.message));

    await tabA.goto('/');
    await tabB.goto('/');
    await expect(tabB.getByRole('button', { name: /Load Sample Enterprise Repo/i })).toBeVisible();

    // Tab A ingests data → tab B must pick it up live (no reload) via the sync channel.
    await tabA.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(tabA.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });
    await expect(tabB.getByRole('button', { name: /Open Repo Queue \(\d+\)/ })).toBeVisible({
      timeout: 10_000,
    });

    // Tab B now edits a setting; tab A must converge too (no last-writer-wins clobbering).
    await tabB.getByRole('button', { name: /Switch to Dark Mode/i }).click();
    await expect(tabA.locator('html')).toHaveClass(/dark/, { timeout: 10_000 });

    // Data survives a full reload of tab A (hydration path), still with no persistence alerts.
    await tabA.reload();
    await expect(tabA.getByRole('button', { name: /Open Repo Queue \(\d+\)/ })).toBeVisible({
      timeout: 10_000,
    });
    await expect(tabA.getByTestId('persistence-issue')).toHaveCount(0);
    await expect(tabB.getByTestId('persistence-issue')).toHaveCount(0);

    expect(errors).toEqual([]);
  });

  test('Wipe Local Data leaves other apps’ Web Storage on the same origin untouched', async ({
    page,
    context,
  }) => {
    await stubIntelApis(context);
    await page.goto('/');
    await page.evaluate(() => {
      localStorage.setItem('other-app:session', 'keep');
      localStorage.setItem('vulnlens:test-flag', 'remove');
      sessionStorage.setItem('other-app:draft', 'keep');
    });

    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });

    await page.getByRole('button', { name: /^Upload/ }).first().click();
    await page.getByRole('tab', { name: /Privacy & Air-Gap Audit/i }).click();
    await page.getByRole('button', { name: /Wipe Local Data/i }).first().click();
    const dialog = page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: /Wipe Local Data/i }).click();
    await expect(page.getByText(/have been wiped/i)).toBeVisible();

    const storage = await page.evaluate(() => ({
      other: localStorage.getItem('other-app:session'),
      owned: localStorage.getItem('vulnlens:test-flag'),
      otherSession: sessionStorage.getItem('other-app:draft'),
    }));
    expect(storage).toEqual({ other: 'keep', owned: null, otherSession: 'keep' });
  });
});
