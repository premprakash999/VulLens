import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

// Gate: no serious/critical WCAG A/AA violations on the landing view.
test('landing view has no serious or critical accessibility violations', async ({ page }) => {
  await page.goto('/');
  await expect(page).toHaveTitle(/VulnLens/i);
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
  const blocking = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(
    blocking.map((v) => `${v.id}: ${v.nodes.length} node(s) — ${v.help}`),
  ).toEqual([]);
});
