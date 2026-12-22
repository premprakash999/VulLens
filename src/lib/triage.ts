import { sanitizeTriageNotesMap } from '@/src/lib/sanitize';
import type { TriageNote, TriageStatus, VexJustification } from '@/src/types/vulnlens';

export const TRIAGE_STATUS_OPTIONS: ReadonlyArray<{
  readonly value: TriageStatus;
  readonly label: string;
}> = [
  { value: 'OPEN', label: 'Open' },
  { value: 'IN_PROGRESS', label: 'In Progress' },
  { value: 'MITIGATED', label: 'Mitigated / Patch Ready' },
  { value: 'ACCEPTED_RISK', label: 'Accepted Risk (Waiver)' },
  { value: 'FALSE_POSITIVE', label: 'False Positive / Unreachable' },
];

export const VEX_JUSTIFICATION_OPTIONS: ReadonlyArray<{
  readonly value: VexJustification;
  readonly label: string;
}> = [
  { value: 'code_not_present', label: 'Code not present' },
  { value: 'code_not_reachable', label: 'Code not reachable' },
  { value: 'requires_configuration', label: 'Requires configuration' },
  { value: 'requires_dependency', label: 'Requires dependency' },
  { value: 'requires_environment', label: 'Requires environment' },
  { value: 'protected_by_compiler', label: 'Protected by compiler' },
  { value: 'protected_at_runtime', label: 'Protected at runtime' },
  { value: 'protected_at_perimeter', label: 'Protected at perimeter' },
];

export interface BulkTriageInput {
  readonly findingIds: readonly string[];
  readonly existingNotes: Record<string, TriageNote>;
  readonly status: TriageStatus;
  readonly owner?: string;
  readonly note?: string;
  readonly vexJustification?: VexJustification | '';
  readonly waiverExpiresAt?: string;
  readonly nowIso?: string;
}

/**
 * Builds sanitized TriageNote records for a bulk action without clobbering existing
 * per-finding owner/note text when the corresponding bulk fields are left blank.
 */
export function buildBulkTriageNotes(input: BulkTriageInput): TriageNote[] {
  const timestamp = input.nowIso || new Date().toISOString();
  const trimmedOwner = input.owner?.trim() || '';
  const trimmedNote = input.note?.trim() || '';
  const allowsVex = input.status === 'FALSE_POSITIVE' || input.status === 'ACCEPTED_RISK';
  const allowsWaiver = input.status === 'ACCEPTED_RISK';

  const rawMap: Record<string, unknown> = Object.create(null);
  const seen = new Set<string>();

  for (const id of input.findingIds) {
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const prev = input.existingNotes[id];
    const nextVex = allowsVex
      ? input.vexJustification || prev?.vexJustification || undefined
      : undefined;
    const nextWaiver = allowsWaiver
      ? input.waiverExpiresAt || prev?.waiverExpiresAt || undefined
      : undefined;

    rawMap[id] = {
      findingId: id,
      status: input.status,
      owner: trimmedOwner || prev?.owner || undefined,
      note: trimmedNote || prev?.note || '',
      vexJustification: nextVex,
      waiverExpiresAt: nextWaiver,
      updatedAt: timestamp,
    };
  }

  return Object.values(sanitizeTriageNotesMap(rawMap));
}
