import { readFile } from 'node:fs/promises';
import { type BrowserContext, expect, test } from '@playwright/test';

async function stubIntelApis(context: BrowserContext): Promise<void> {
  const json = (body: unknown) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  await context.route('https://api.osv.dev/**', (r) => r.fulfill(json({ results: [] })));
  await context.route('https://api.github.com/advisories**', (r) => r.fulfill(json([])));
  await context.route('https://services.nvd.nist.gov/**', (r) => r.fulfill(json({ vulnerabilities: [] })));
  await context.route('https://api.first.org/**', (r) => r.fulfill(json({ data: [] })));
}

test.describe('Copy-ready fixes and fix plan', () => {
  test('a finding shows how to fix it, and the fix plan copies and downloads the selected upgrades', async ({
    page,
    context,
  }) => {
    await stubIntelApis(context);
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    const pageErrors: string[] = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));

    await page.goto('/');
    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });

    // Finding detail: Log4Shell is fixed by setting the log4j2.version property in pom.xml to 2.17.1.
    await page.getByText(/CVE-2021-44228/i).first().click();
    const fix = page.getByRole('dialog').getByTestId('fix-suggestion');
    await expect(fix).toBeVisible();
    await expect(fix.getByText('How to fix')).toBeVisible();
    await fix.getByRole('group', { name: 'Command shell' }).getByRole('button', { name: 'Bash / Git Bash' }).click();
    const upgrade = 'mvn -q versions:set-property -Dproperty=log4j2.version -DnewVersion=2.17.1 -DgenerateBackupPoms=false';
    await expect(fix.locator('pre').first()).toHaveText(upgrade);
    await expect(fix.getByText('Or edit by hand')).toBeVisible();
    await expect(fix.getByText('<log4j2.version>2.17.1</log4j2.version>')).toBeVisible();

    // Upgrade, test, and roll back to 2.14.1 if the tests fail.
    const safe = fix.getByTestId('safe-upgrade');
    await expect(safe.locator('pre')).toHaveText(
      `${upgrade} && mvn -q test || { echo 'Upgrade or tests failed: restoring org.apache.logging.log4j:log4j-core 2.14.1'; mvn -q versions:set-property -Dproperty=log4j2.version -DnewVersion=2.14.1 -DgenerateBackupPoms=false; }`
    );
    await safe.getByRole('textbox', { name: 'Test command' }).fill('mvn -q verify');
    await expect(safe.locator('pre')).toContainText(' && mvn -q verify || ');
    await fix.getByRole('group', { name: 'Command shell' }).getByRole('button', { name: 'PowerShell' }).click();
    await expect(safe.locator('pre')).toContainText('if ($LASTEXITCODE -eq 0) { mvn -q verify }; if ($LASTEXITCODE -ne 0) {');
    await fix.getByRole('group', { name: 'Command shell' }).getByRole('button', { name: 'Bash / Git Bash' }).click();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toHaveCount(0);

    // Fix plan view.
    await page.getByRole('group', { name: 'Repo queue view' }).getByRole('button', { name: 'Fix plan' }).click();
    const plan = page.getByTestId('fix-plan');
    await expect(plan).toBeVisible();
    await expect(plan.getByText(/upgrades? fix \d+ findings?/)).toBeVisible();
    await expect(plan.getByTestId('fix-plan-step').first()).toBeVisible();
    await expect(plan.getByText('jsonwebtoken', { exact: true })).toBeVisible();
    await expect(plan.getByTestId('fix-plan-step').filter({ hasText: 'jsonwebtoken' }).getByText('major upgrade')).toBeVisible();

    // Copy everything, then leave one upgrade out and copy again.
    await plan.getByRole('button', { name: /Copy selected/ }).click();
    const all = await page.evaluate(() => navigator.clipboard.readText());
    expect(all).toContain('# VulnLens fix plan');
    expect(all).toContain('npm install express@4.19.2');
    expect(all).toContain('npm install jsonwebtoken@9.0.0');

    await plan.getByRole('checkbox', { name: 'Include jsonwebtoken in the copied plan' }).uncheck();
    await plan.getByRole('button', { name: /Copy selected/ }).click();
    const some = await page.evaluate(() => navigator.clipboard.readText());
    expect(some).toContain('npm install express@4.19.2');
    expect(some).not.toContain('jsonwebtoken');

    // With tests on, each upgrade runs the tests and rolls back on failure.
    await plan.getByRole('checkbox', { name: /Run tests after each upgrade/ }).check();
    await plan.getByRole('button', { name: /Copy selected/ }).click();
    const tested = await page.evaluate(() => navigator.clipboard.readText());
    expect(tested).toContain(
      "npm install express@4.19.2 && npm test || { echo 'Upgrade or tests failed: restoring express 4.18.2'; npm install express@4.18.2; }"
    );
    await plan.getByRole('checkbox', { name: /Run tests after each upgrade/ }).uncheck();

    // Download the script.
    const downloadPromise = page.waitForEvent('download');
    await plan.getByRole('button', { name: /Script \(\.sh\)/ }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe('vulnlens-fix-plan.sh');
    const script = await readFile(await download.path(), 'utf8');
    expect(script).toContain('npm install express@4.19.2');
    expect(script).not.toContain('jsonwebtoken');

    // Back to the findings table.
    await page.getByRole('group', { name: 'Repo queue view' }).getByRole('button', { name: /Findings/ }).click();
    await expect(page.getByTestId('fix-plan')).toHaveCount(0);
    expect(pageErrors).toEqual([]);
  });
});
