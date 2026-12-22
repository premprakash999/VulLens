import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import { beforeEach, describe, it } from 'node:test';

import {
  isQuotaExceededError,
  isWorkspaceVersionTooNew,
  loadWorkspaceFromDb,
  loadWorkspaceRecordFromDb,
  saveTriageNotesBatchToDb,
  saveTriageNoteToDb,
  saveWorkspaceToDb,
  wipeAllLocalStorage,
  WORKSPACE_SCHEMA_VERSION,
  WorkspaceConflictError,
} from '@/src/lib/indexeddb';
import { sanitizeImportedWorkspace } from '@/src/lib/sanitize';
import { buildBulkTriageNotes } from '@/src/lib/triage';

const DB_NAME = 'vulnlens_local_workbench_v1';

function makeSnapshot(overrides = {}) {
  return {
    version: WORKSPACE_SCHEMA_VERSION,
    exportedAt: '2026-12-01T00:00:00.000Z',
    workspaceName: 'Test Workspace',
    networkMode: 'AIR_GAPPED',
    userRole: 'seceng',
    themeMode: 'dark',
    documents: [
      {
        id: 'doc-1',
        filename: 'package.json',
        fileType: 'NPM_PACKAGE_JSON',
        sizeBytes: 2,
        uploadedAt: '2026-12-01T00:00:00.000Z',
        itemCount: 0,
        summary: 'x',
        rawContent: '{}',
      },
    ],
    packages: [],
    vitRecords: [],
    artifactRecords: [],
    findings: [],
    triageNotes: {},
    customKevCatalog: null,
    ...overrides,
  };
}

/** Writes a raw record straight into IndexedDB (simulates corrupt / foreign-version data). */
async function putRawWorkspaceRecord(record) {
  await loadWorkspaceRecordFromDb(); // make sure the app has created the DB schema
  const db = await new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  await new Promise((resolve, reject) => {
    const tx = db.transaction('workspace', 'readwrite');
    tx.objectStore('workspace').put(record);
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

describe('Workspace load results never confuse failure with "empty" (C7)', () => {
  beforeEach(async () => {
    await wipeAllLocalStorage();
  });

  it("returns 'empty' only when nothing has been saved", async () => {
    assert.deepEqual(await loadWorkspaceRecordFromDb(), { status: 'empty' });
  });

  it("returns 'ok' with the validated snapshot and revision after a save", async () => {
    const rev = await saveWorkspaceToDb(makeSnapshot(), 0);
    assert.equal(rev, 1);
    const res = await loadWorkspaceRecordFromDb();
    assert.equal(res.status, 'ok');
    assert.equal(res.snapshot.revision, 1);
    assert.equal(res.snapshot.documents[0].id, 'doc-1');
    assert.equal(res.snapshot.userRole, 'seceng');
  });

  it("reports a non-object stored snapshot as 'error', not as an empty workspace", async () => {
    await putRawWorkspaceRecord({ key: 'active', snapshot: 'corrupted-string' });
    const res = await loadWorkspaceRecordFromDb();
    assert.equal(res.status, 'error');
    assert.match(res.reason, /corrupted/i);
    assert.equal(await loadWorkspaceFromDb(), null);
  });

  it("refuses to downgrade data written by a newer major schema ('too-new')", async () => {
    await putRawWorkspaceRecord({ key: 'active', snapshot: makeSnapshot({ version: '3.0.0', revision: 7 }) });
    assert.deepEqual(await loadWorkspaceRecordFromDb(), { status: 'too-new', storedVersion: '3.0.0' });
    assert.equal(await loadWorkspaceFromDb(), null);
  });

  it('still migrates older 2.x / unversioned snapshots', async () => {
    await putRawWorkspaceRecord({ key: 'active', snapshot: makeSnapshot({ version: '2.2.0' }) });
    const res = await loadWorkspaceRecordFromDb();
    assert.equal(res.status, 'ok');
    assert.equal(res.snapshot.version, WORKSPACE_SCHEMA_VERSION);
  });
});

describe('Schema version gate', () => {
  it('flags only strictly newer majors', () => {
    assert.equal(isWorkspaceVersionTooNew('3.0.0'), true);
    assert.equal(isWorkspaceVersionTooNew('10.1'), true);
    assert.equal(isWorkspaceVersionTooNew(WORKSPACE_SCHEMA_VERSION), false);
    assert.equal(isWorkspaceVersionTooNew('2.9.9'), false);
    assert.equal(isWorkspaceVersionTooNew('1.0.0'), false);
    assert.equal(isWorkspaceVersionTooNew(undefined), false);
    assert.equal(isWorkspaceVersionTooNew('garbage'), false);
  });
});

describe('Revision conflicts between tabs (C5, end-to-end through IndexedDB)', () => {
  beforeEach(async () => {
    await wipeAllLocalStorage();
  });

  it('rejects a stale write from a tab that has not seen the newer revision', async () => {
    await saveWorkspaceToDb(makeSnapshot(), 0); // tab A → rev 1
    await saveWorkspaceToDb(makeSnapshot({ userRole: 'manager' }), 1); // tab A → rev 2

    await assert.rejects(
      saveWorkspaceToDb(makeSnapshot({ userRole: 'dev', documents: [] }), 1), // stale tab B
      (err) => err instanceof WorkspaceConflictError && err.currentRevision === 2
    );

    const res = await loadWorkspaceRecordFromDb();
    assert.equal(res.snapshot.userRole, 'manager');
    assert.equal(res.snapshot.documents.length, 1);
  });
});

describe('Storage error handling (C4)', () => {
  it('recognises storage-full errors across browser engines', () => {
    assert.equal(isQuotaExceededError({ name: 'QuotaExceededError' }), true);
    assert.equal(isQuotaExceededError({ name: 'NS_ERROR_DOM_QUOTA_REACHED' }), true);
    assert.equal(isQuotaExceededError({ code: 22 }), true);
    assert.equal(isQuotaExceededError(new Error('The quota has been exceeded.')), true);
    assert.equal(isQuotaExceededError(new Error('Network down')), false);
    assert.equal(isQuotaExceededError(null), false);
  });

  it('saves triage notes and surfaces failures as rejections (never hangs)', async () => {
    await saveTriageNoteToDb({
      findingId: 'f-1',
      status: 'ACCEPTED_RISK',
      note: 'reviewed',
      updatedAt: '2026-12-01T00:00:00.000Z',
    });
    await assert.rejects(saveTriageNoteToDb({ note: 'missing key path' }));
  });
});

describe('Imported workspace documents are validated', () => {
  it('drops malformed documents instead of trusting them', () => {
    const imported = sanitizeImportedWorkspace(
      JSON.stringify(
        makeSnapshot({
          documents: [
            null,
            'x',
            { id: 'd', filename: 'a.json' }, // missing rawContent
            { id: '', filename: 'b.json', rawContent: '' },
            { id: 'ok', filename: 'pom.xml', rawContent: '<project/>' },
          ],
        })
      )
    );
    assert.deepEqual(
      imported.documents.map((d) => d.id),
      ['ok']
    );
  });
});

describe('Bulk triage & atomic batch persistence (Feature #2)', () => {
  beforeEach(async () => {
    await wipeAllLocalStorage();
  });

  it('persists a batch of triage notes atomically and rejects on invalid record', async () => {
    await saveTriageNotesBatchToDb([]);
    await saveWorkspaceToDb(makeSnapshot(), 0);
    await saveTriageNotesBatchToDb([
      {
        findingId: 'f-1',
        status: 'ACCEPTED_RISK',
        owner: 'AppSec',
        note: 'waived',
        vexJustification: 'protected_at_perimeter',
        waiverExpiresAt: '2099-01-01',
        updatedAt: '2026-12-22T00:00:00.000Z',
      },
      {
        findingId: 'f-2',
        status: 'FALSE_POSITIVE',
        note: 'unreachable',
        vexJustification: 'code_not_reachable',
        updatedAt: '2026-12-22T00:00:00.000Z',
      },
    ]);

    const loaded = await loadWorkspaceRecordFromDb();
    assert.equal(loaded.status, 'ok');
    assert.equal(loaded.snapshot.triageNotes['f-1']?.waiverExpiresAt, '2099-01-01');
    assert.equal(loaded.snapshot.triageNotes['f-2']?.vexJustification, 'code_not_reachable');

    await assert.rejects(saveTriageNotesBatchToDb([{ status: 'OPEN', note: 'missing findingId' }]));
  });

  it('builds bulk notes non-destructively without clobbering existing owner/note and strips unsafe keys', () => {
    const existing = {
      'f-1': {
        findingId: 'f-1',
        status: 'OPEN',
        owner: 'Payments-Team',
        note: 'Investigating reachability',
        updatedAt: '2026-12-01T00:00:00.000Z',
      },
    };
    const batch = buildBulkTriageNotes({
      findingIds: ['f-1', 'f-1', '__proto__', 'f-2'],
      existingNotes: existing,
      status: 'ACCEPTED_RISK',
      owner: '',
      note: '',
      vexJustification: 'protected_at_runtime',
      waiverExpiresAt: '2099-06-30',
      nowIso: '2026-12-22T00:00:00.000Z',
    });
    assert.equal(batch.length, 2);
    const f1 = batch.find((n) => n.findingId === 'f-1');
    assert.equal(f1?.owner, 'Payments-Team');
    assert.equal(f1?.note, 'Investigating reachability');
    assert.equal(f1?.vexJustification, 'protected_at_runtime');
    assert.equal(f1?.waiverExpiresAt, '2099-06-30');

    // Moving to MITIGATED clears stale VEX/waiver fields
    const cleared = buildBulkTriageNotes({
      findingIds: ['f-1'],
      existingNotes: { 'f-1': f1 },
      status: 'MITIGATED',
      nowIso: '2026-12-22T01:00:00.000Z',
    });
    assert.equal(cleared[0]?.vexJustification, undefined);
    assert.equal(cleared[0]?.waiverExpiresAt, undefined);
  });
});
