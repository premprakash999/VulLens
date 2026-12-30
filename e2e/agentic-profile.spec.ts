import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

const REQUIREMENTS = ['langgraph==0.2.0', 'langchain-openai==0.2.0', 'mcp==1.2.0', 'chromadb==0.5.0', 'fastapi==0.115.0'].join('\n');

test.describe('Agentic AI profile', () => {
  test.beforeEach(async ({ page }) => {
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
  });

  test('detects AI packages, applies suggestions, saves answers and survives a reload', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Air-Gap|Live Mode/i }).first().click();
    await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
    await page.locator('input[type="file"]').first().setInputFiles({
      name: 'requirements.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from(REQUIREMENTS),
    });
    await page.getByRole('button', { name: /Repo|Workbench|Findings/i }).first().click();

    const panel = page.getByTestId('agentic-profile-panel');
    await expect(panel).toBeVisible({ timeout: 10_000 });
    await expect(panel.getByTestId('agentic-components')).toContainText('langgraph');
    await expect(panel.getByTestId('agentic-components')).toContainText('chromadb');
    await expect(panel.getByTestId('agentic-components')).not.toContainText('fastapi');
    await expect(panel).toContainText(/Not set/);

    // Suggestions fill LC, CP, AP and ES; reward hacking stays "Not sure".
    await panel.getByRole('button', { name: 'Use 4 suggestions' }).click();
    await expect(panel.getByTestId('agentic-vector')).toHaveText('AIVSS:1.0/LC:I/CP:C/AP:C/RH:X/ES:W');
    // LC:I with CP:C is already A2, so the unanswered RH cannot change the class.
    await expect(panel.getByTestId('agentic-effect-class')).toHaveText('Effect Class A2 · Substantial');
    await expect(panel.getByTestId('agentic-profile-summary')).toContainText('cannot change this class');

    await panel.getByRole('button', { name: 'Edit answers' }).click();
    const rh = panel.getByRole('group', { name: /game its own goal/ });
    await rh.getByRole('radio', { name: /^None/ }).check();
    await expect(panel.getByTestId('agentic-vector')).toHaveText('AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W');
    await expect(panel.getByTestId('agentic-profile-summary')).not.toContainText('Not sure');

    // Only "Not sure" answers that could change the class make the result a range.
    const lc = panel.getByRole('group', { name: /steer what the AI does/ });
    await lc.getByRole('radio', { name: /^Not sure/ }).check();
    await expect(panel.getByTestId('agentic-effect-class')).toHaveText('Provisional: Effect Class A1–A2');
    await lc.getByRole('radio', { name: /^Indirect/ }).check();
    await expect(panel.getByTestId('agentic-effect-class')).toHaveText('Effect Class A2 · Substantial');

    const axe = await new AxeBuilder({ page })
      .include('[data-testid="agentic-profile-panel"]')
      .withTags(['wcag2a', 'wcag2aa'])
      .analyze();
    expect(
      axe.violations
        .filter((v) => v.impact === 'serious' || v.impact === 'critical')
        .map((v) => `${v.id}: ${v.help}`)
    ).toEqual([]);

    // Saved to IndexedDB: still there after a reload.
    await page.waitForTimeout(600);
    await page.reload();
    await page.getByRole('button', { name: /Repo|Workbench|Findings/i }).first().click();
    await expect(page.getByTestId('agentic-vector')).toHaveText('AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W', {
      timeout: 10_000,
    });

    await page.getByTestId('agentic-profile-panel').getByRole('button', { name: 'Clear' }).click();
    await expect(page.getByTestId('agentic-profile-panel')).toContainText(/Not set/);
  });

  test('renders AIVSS score in findings table and detail drawer when profile is active', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Air-Gap|Live Mode/i }).first().click();
    await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
    await page.locator('input[type="file"]').first().setInputFiles([
      {
        name: 'requirements.txt',
        mimeType: 'text/plain',
        buffer: Buffer.from(REQUIREMENTS),
      },
      {
        name: 'package-lock.json',
        mimeType: 'application/json',
        buffer: Buffer.from(
          JSON.stringify({
            name: 'agent-app',
            lockfileVersion: 3,
            packages: {
              '': { name: 'agent-app', version: '1.0.0' },
              'node_modules/lodash': { version: '4.17.20' },
            },
          })
        ),
      },
    ]);
    await page.getByRole('button', { name: /Repo|Workbench|Findings/i }).first().click();

    const panel = page.getByTestId('agentic-profile-panel');
    await expect(panel).toBeVisible({ timeout: 10_000 });
    await panel.getByRole('button', { name: 'Use 4 suggestions' }).click();
    await expect(panel.getByTestId('agentic-effect-class')).toHaveText('Effect Class A2 · Substantial');

    const aivssBadge = page.getByTestId('finding-aivss-badge').first();
    await expect(aivssBadge).toBeVisible({ timeout: 10_000 });
    await expect(aivssBadge).toContainText(/AIVSS \d+\.\d/);
    await expect(aivssBadge).toContainText('[A2]');

    // Open the finding detail drawer and verify the AIVSS breakdown card renders cleanly
    await aivssBadge.click();
    const drawerCard = page.getByTestId('aivss-drawer-card');
    await expect(drawerCard).toBeVisible({ timeout: 5_000 });
    await expect(drawerCard).toContainText('OWASP AIVSS v1.0');
    await expect(drawerCard).toContainText('A2 · Substantial');
    await expect(drawerCard).toContainText('AIVSS:1.0/LC:I/CP:C/AP:C/RH:X/ES:W');

    const axe = await new AxeBuilder({ page })
      .include('[data-testid="aivss-drawer-card"]')
      .withTags(['wcag2a', 'wcag2aa'])
      .analyze();
    expect(
      axe.violations
        .filter((v) => v.impact === 'serious' || v.impact === 'critical')
        .map((v) => `${v.id}: ${v.help}`)
    ).toEqual([]);
  });

  test('filters to findings raised by the AI context and follows profile answers', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Air-Gap|Live Mode/i }).first().click();
    await page.getByRole('button', { name: /Upload|Settings/i }).first().click();
    await page.locator('input[type="file"]').first().setInputFiles({
      name: 'package-lock.json',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          name: 'agent-app',
          lockfileVersion: 3,
          packages: { '': { name: 'agent-app', version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.20' } },
        })
      ),
    });
    await page.getByRole('button', { name: /Repo|Workbench|Findings/i }).first().click();
    await expect(page.getByText(/CVE-2021-23337/).first()).toBeVisible({ timeout: 10_000 });

    // No profile: no AI filter.
    const filter = page.getByTestId('agentic-only-filter');
    await expect(filter).toHaveCount(0);

    const panel = page.getByTestId('agentic-profile-panel');
    // No AI packages in this repo, so the panel starts compact.
    await panel.getByRole('button', { name: /Configure AIVSS/ }).click();
    const answer = (question: RegExp, value: RegExp) =>
      panel.getByRole('group', { name: question }).getByRole('radio', { name: value }).check();

    // LC:I with the rest "Not sure": AIVSS could rise above CVSS 7.2, so lodash is raised.
    await answer(/steer what the AI does/, /^Indirect/);
    await expect(filter).toBeVisible();
    await filter.click();
    await expect(filter).toHaveAttribute('aria-pressed', 'true');
    await expect(page.getByText(/CVE-2021-23337/).first()).toBeVisible();

    // Answered as A0 (no agentic amplification): nothing is raised any more.
    await answer(/steer what the AI does/, /^None/);
    await answer(/remember anything/, /^None/);
    await answer(/pass work or instructions/, /^None/);
    await answer(/game its own goal/, /^None/);
    await expect(panel.getByTestId('agentic-effect-class')).toHaveText(/A0/);
    await expect(page.getByText(/CVE-2021-23337/)).toHaveCount(0);

    await filter.click();
    await expect(page.getByText(/CVE-2021-23337/).first()).toBeVisible();
  });
});
