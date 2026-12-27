import { readFile } from 'node:fs/promises';
import { type BrowserContext, expect, type Page, test } from '@playwright/test';

/**
 * Behaviour pins for the workspace hook: settings persistence across reloads, the
 * export -> wipe -> import round trip, and imported settings/profiles surviving hydration.
 * Written against the pre-refactor hook so the split into smaller hooks can be verified.
 */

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

/** Reads the persisted workspace snapshot straight from IndexedDB. */
async function readSavedWorkspace(page: Page): Promise<Record<string, unknown> | null> {
  return page.evaluate(
    () =>
      new Promise<Record<string, unknown> | null>((resolve, reject) => {
        const req = indexedDB.open('vulnlens_local_workbench_v1');
        req.onerror = () => reject(req.error);
        req.onsuccess = () => {
          const db = req.result;
          const get = db.transaction('workspace').objectStore('workspace').get('active');
          get.onsuccess = () => {
            db.close();
            resolve((get.result?.snapshot as Record<string, unknown>) ?? null);
          };
          get.onerror = () => reject(get.error);
        };
      })
  );
}

async function waitForSaved(
  page: Page,
  predicate: (snap: Record<string, unknown>) => boolean
): Promise<Record<string, unknown>> {
  let last: Record<string, unknown> | null = null;
  await expect
    .poll(
      async () => {
        last = await readSavedWorkspace(page);
        return last !== null && predicate(last);
      },
      { timeout: 10_000 }
    )
    .toBe(true);
  return last as unknown as Record<string, unknown>;
}

/** The app writes its first snapshot once startup hydration has finished. */
async function waitForHydrated(page: Page): Promise<void> {
  await waitForSaved(page, () => true);
}

/** Imports a workspace file through the visible "Import Workspace" button's file picker. */
async function importWorkspaceFile(
  page: Page,
  file: string | { name: string; mimeType: string; buffer: Buffer }
): Promise<void> {
  const chooserPromise = page.waitForEvent('filechooser');
  await page.getByRole('button', { name: /^Import Workspace$/ }).click();
  const chooser = await chooserPromise;
  await chooser.setFiles(file);
}

async function openPrivacyTab(page: Page): Promise<void> {
  await page.getByRole('button', { name: /^Upload/ }).first().click();
  await page.getByRole('tab', { name: /Privacy & Air-Gap Audit/i }).click();
}

test.describe('Workspace behaviour (settings, export/import, hydration)', () => {
  test.beforeEach(async ({ context }) => {
    await stubIntelApis(context);
  });

  test('theme and Air-Gap mode are saved and restored after a reload', async ({ page }) => {
    const errors: string[] = [];
    page.on('pageerror', (e) => errors.push(e.message));

    await page.goto('/');
    await waitForHydrated(page);
    await page.getByRole('button', { name: /Switch to Dark Mode/i }).click();
    const airGap = page
      .getByRole('group', { name: 'Network mode switch' })
      .getByRole('button', { name: 'Air-Gap' });
    await airGap.click();
    await expect(airGap).toHaveAttribute('aria-pressed', 'true');

    const saved = await waitForSaved(
      page,
      (s) => s.themeMode === 'dark' && s.networkMode === 'AIR_GAPPED'
    );
    expect(saved.version).toBeTruthy();

    await page.reload();
    await expect(page.locator('html')).toHaveClass(/dark/);
    await expect(page.getByRole('button', { name: /Switch to Light Mode/i })).toBeVisible();
    await expect(
      page.getByRole('group', { name: 'Network mode switch' }).getByRole('button', { name: 'Air-Gap' })
    ).toHaveAttribute('aria-pressed', 'true');
    // After hydration the restored settings are written back unchanged.
    await page.waitForTimeout(800);
    const afterReload = await readSavedWorkspace(page);
    expect(afterReload?.themeMode).toBe('dark');
    expect(afterReload?.networkMode).toBe('AIR_GAPPED');
    expect(errors).toEqual([]);
  });

  test('export, wipe, then import restores the same workspace', async ({ page }) => {
    await page.goto('/');
    await waitForHydrated(page);
    await page.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await expect(page.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });
    const before = await waitForSaved(
      page,
      (s) => Array.isArray(s.documents) && (s.documents as unknown[]).length > 0
    );
    const docCount = (before.documents as unknown[]).length;

    await openPrivacyTab(page);
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /Export Workspace \(\.json\)/i }).first().click();
    const download = await downloadPromise;
    const exportPath = await download.path();
    const exported = JSON.parse(await readFile(exportPath, 'utf8'));
    expect(exported.documents).toHaveLength(docCount);
    expect(exported.packages.length).toBeGreaterThan(0);
    expect(exported.workspaceName).toBe('VulnLens Local Workspace');
    expect(exported.revision).toBeUndefined();

    await page.getByRole('button', { name: /Wipe Local Data/i }).first().click();
    await page.getByRole('dialog').getByRole('button', { name: /Wipe Local Data/i }).click();
    await expect(page.getByText(/have been wiped/i)).toBeVisible();
    await waitForSaved(page, (s) => Array.isArray(s.documents) && (s.documents as unknown[]).length === 0);

    await importWorkspaceFile(page, exportPath);
    await expect(page.getByText(new RegExp(`Imported workspace \\(${docCount} sources`))).toBeVisible();
    const restored = await waitForSaved(
      page,
      (s) => Array.isArray(s.documents) && (s.documents as unknown[]).length === docCount
    );
    expect((restored.packages as unknown[]).length).toBe(exported.packages.length);
    expect((restored.findings as unknown[]).length).toBe(exported.findings.length);
  });

  test('imported settings and custom tech-stack profiles survive a reload', async ({ page }) => {
    await page.goto('/');
    await waitForHydrated(page);

    const profile = {
      id: 'profile-e2e-custom',
      name: 'E2E Rust + Go',
      description: 'Pinned by workspace-behaviour.spec',
      ecosystems: ['crates.io', 'Go'],
    };
    const workspace = {
      version: '2.3.0',
      exportedAt: '2026-01-01T00:00:00.000Z',
      workspaceName: 'Imported',
      networkMode: 'AIR_GAPPED',
      userRole: 'manager',
      themeMode: 'dark',
      alertCvssThreshold: 7.5,
      refreshIntervalMinutes: 15,
      intelligenceSource: 'NVD',
      customProfiles: [profile],
      activeProfileId: profile.id,
      documents: [],
      packages: [],
      vitRecords: [],
      artifactRecords: [],
      findings: [],
      triageNotes: {},
    };

    await openPrivacyTab(page);
    await importWorkspaceFile(page, {
      name: 'workspace.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(workspace)),
    });
    await expect(page.getByText(/Imported workspace \(0 sources/)).toBeVisible();

    const expectSettings = (s: Record<string, unknown>) =>
      s.networkMode === 'AIR_GAPPED' &&
      s.userRole === 'manager' &&
      s.themeMode === 'dark' &&
      s.alertCvssThreshold === 7.5 &&
      s.refreshIntervalMinutes === 15 &&
      s.intelligenceSource === 'NVD' &&
      s.activeProfileId === profile.id &&
      Array.isArray(s.customProfiles) &&
      (s.customProfiles as Array<{ id: string }>).some((p) => p.id === profile.id);

    await waitForSaved(page, expectSettings);
    await page.reload();
    await expect(page.locator('html')).toHaveClass(/dark/);
    await page.waitForTimeout(800);
    const afterReload = await readSavedWorkspace(page);
    expect(afterReload && expectSettings(afterReload)).toBe(true);
  });

  test('active Air-Gap mode is preserved when importing a LIVE_OSV workspace', async ({ page }) => {
    await page.goto('/');
    await waitForHydrated(page);

    const airGap = page
      .getByRole('group', { name: 'Network mode switch' })
      .getByRole('button', { name: 'Air-Gap' });
    await airGap.click();
    await expect(airGap).toHaveAttribute('aria-pressed', 'true');
    await waitForSaved(page, (s) => s.networkMode === 'AIR_GAPPED');

    const liveWorkspace = {
      version: '2.3.0',
      exportedAt: '2026-01-01T00:00:00.000Z',
      workspaceName: 'Untrusted Live Import',
      networkMode: 'LIVE_OSV',
      documents: [],
      packages: [],
      vitRecords: [],
      artifactRecords: [],
      findings: [],
      triageNotes: {},
    };

    await openPrivacyTab(page);
    await importWorkspaceFile(page, {
      name: 'live-workspace.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(liveWorkspace)),
    });

    await expect(page.getByText(/Strict Air-Gapped Mode preserved/i)).toBeVisible();
    await expect(airGap).toHaveAttribute('aria-pressed', 'true');
    await page.waitForTimeout(800);
    const saved = await readSavedWorkspace(page);
    expect(saved?.networkMode).toBe('AIR_GAPPED');
  });
});

test.describe('Cross-tab settings merge', () => {
  test('a setting changed in one tab while another tab is saving scan results is kept', async ({
    context,
  }) => {
    await stubIntelApis(context);
    const errors: string[] = [];

    // Tab B opens first on an empty store, so it is fully hydrated before tab A starts work.
    const tabB = await context.newPage();
    tabB.on('pageerror', (e) => errors.push(e.message));
    await tabB.goto('/');
    await waitForHydrated(tabB);

    const tabA = await context.newPage();
    tabA.on('pageerror', (e) => errors.push(e.message));
    await tabA.goto('/');
    await expect(tabA.getByRole('button', { name: /Load Sample Enterprise Repo/i })).toBeVisible();

    // Tab A ingests and correlates the sample (several saves in a row); tab B flips the theme
    // while those saves are landing. Before the merge fix, tab A's next save could undo it.
    await tabA.getByRole('button', { name: /Load Sample Enterprise Repo/i }).click();
    await waitForSaved(tabB, (s) => Array.isArray(s.documents) && s.documents.length > 0);
    await tabB.getByRole('button', { name: /Switch to Dark Mode/i }).click();
    await expect(tabA.getByText(/CVE-2021-44228/i).first()).toBeVisible({ timeout: 15_000 });

    const saved = await waitForSaved(
      tabB,
      (s) =>
        s.themeMode === 'dark' &&
        Array.isArray(s.findings) &&
        s.findings.length > 0 &&
        Array.isArray(s.documents) &&
        s.documents.length > 0
    );
    expect(saved.themeMode).toBe('dark');
    await expect(tabA.locator('html')).toHaveClass(/dark/, { timeout: 10_000 });
    await expect(tabB.locator('html')).toHaveClass(/dark/);

    // Still dark once every pending save has settled, in storage and after a reload.
    await tabB.waitForTimeout(800);
    expect((await readSavedWorkspace(tabB))?.themeMode).toBe('dark');
    await tabA.reload();
    await expect(tabA.getByRole('button', { name: /Open Repo Queue \(\d+\)/ })).toBeVisible({
      timeout: 10_000,
    });
    await expect(tabA.locator('html')).toHaveClass(/dark/);
    expect(errors).toEqual([]);
  });
});
