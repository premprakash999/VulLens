/** Vulnerability ticket exports (ServiceNow VIT, Jira, Qualys, ...) in CSV or JSON. */
import {
  cleanSemver,
  inferEcosystem,
  MAX_PARSED_PACKAGES,
  normalizeSeverity,
  safeJsonParse,
  uid,
} from '@/src/lib/parsers/shared';
import type { ServiceNowVitRecord } from '@/src/types/vulnlens';

// RFC 4180 CSV parser
function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && next === '\n') i++;
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    if (row.some((cell) => cell.length > 0)) rows.push(row);
  }
  return rows;
}

// 7. ServiceNow VIT CSV or JSON parser
export function parseServiceNowVit(
  content: string,
  filename = 'servicenow-vit.csv'
): ServiceNowVitRecord[] {
  const trimmed = content.trim();
  const records: ServiceNowVitRecord[] = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = safeJsonParse<Record<string, unknown> | unknown[]>(trimmed);
    const items: Record<string, unknown>[] = Array.isArray(parsed)
      ? (parsed as Record<string, unknown>[])
      : parsed && typeof parsed === 'object' && Array.isArray(parsed.records)
      ? (parsed.records as Record<string, unknown>[])
      : parsed && typeof parsed === 'object' && Array.isArray(parsed.result)
      ? (parsed.result as Record<string, unknown>[])
      : [];

    items.forEach((item, idx) => {
      const getVal = (...keys: string[]) => {
        for (const k of keys) {
          const found = Object.keys(item).find(
            (ik) => ik.toLowerCase().replace(/[^a-z0-9]/g, '') === k.toLowerCase().replace(/[^a-z0-9]/g, '')
          );
          if (found && item[found] != null) return String(item[found]).trim();
        }
        return '';
      };

      const cveId = getVal(
        'vulnerability',
        'vulnerability_id',
        'cve',
        'cve_id',
        'cveid',
        'advisory',
        'external_id'
      ).toUpperCase();
      const vitNumber =
        getVal('number', 'ticket', 'issue_key', 'vit', 'vit_number', 'id') || `ISSUE-${idx + 1}`;
      const pkg = getVal(
        'package',
        'package_name',
        'pkg_name',
        'component',
        'software',
        'library',
        'dependency',
        'module'
      );
      if (!cveId && !pkg) return;

      records.push({
        id: uid('vit'),
        vitNumber,
        cveId: cveId || 'UNKNOWN-CVE',
        configurationItem:
          getVal('configuration_item', 'cmdb_ci', 'ci', 'repository', 'repo', 'service', 'host', 'asset', 'project') ||
          'Unassigned Asset',
        riskRating: normalizeSeverity(getVal('risk_rating', 'severity', 'priority', 'risk')),
        assignmentGroup:
          getVal('assignment_group', 'group', 'owner_group', 'team', 'owner', 'assignee') ||
          'Unassigned',
        state: getVal('state', 'status') || 'Open',
        packageName: pkg,
        ecosystem: inferEcosystem(pkg),
        detectedVersion: cleanSemver(
          getVal('detected_version', 'installed_version', 'current_version', 'version')
        ),
        fixedVersion:
          cleanSemver(getVal('fixed_version', 'remediation_version', 'patched_version', 'target_version')) ||
          undefined,
        dueDate: getVal('due_date', 'remediation_target', 'sla_due', 'sla') || undefined,
        firstFound: getVal('first_found', 'opened_at', 'detected_at', 'created') || undefined,
        sourceFile: filename,
      });
    });

    return records;
  }

  const rows = parseCsvRows(trimmed);
  if (rows.length < 2) return records;

  const headers = rows[0].map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ''));
  const colIdx = (...candidates: string[]) => {
    for (const c of candidates) {
      const norm = c.toLowerCase().replace(/[^a-z0-9]/g, '');
      const idx = headers.findIndex((h) => h === norm || h.includes(norm));
      if (idx !== -1) return idx;
    }
    return -1;
  };

  const iNum = colIdx('number', 'ticket', 'issuekey', 'vitnumber', 'vit', 'id');
  const iCve = colIdx('vulnerabilityid', 'vulnerability', 'cveid', 'cve', 'advisory');
  const iCi = colIdx('configurationitem', 'cmdbci', 'repository', 'repo', 'service', 'project', 'ci', 'asset', 'host');
  const iRisk = colIdx('riskrating', 'severity', 'risk', 'priority');
  const iGroup = colIdx('assignmentgroup', 'team', 'owner', 'assignee', 'group');
  const iState = colIdx('state', 'status');
  const iPkg = colIdx('packagename', 'pkgname', 'package', 'component', 'library', 'dependency', 'software', 'module');
  const iVer = colIdx('detectedversion', 'installedversion', 'currentversion', 'version');
  const iFix = colIdx('fixedversion', 'patchedversion', 'targetversion', 'remediationversion');
  const iDue = colIdx('duedate', 'remediationtarget', 'sladue', 'sla');
  const iFirst = colIdx('firstfound', 'detectedat', 'opened', 'created');

  for (let r = 1; r < rows.length; r++) {
    if (records.length >= MAX_PARSED_PACKAGES) break;
    const row = rows[r];
    const get = (i: number) => (i >= 0 && i < row.length ? row[i].trim() : '');
    const cveId = get(iCve).toUpperCase();
    const pkg = get(iPkg);
    if (!cveId && !pkg) continue;

    records.push({
      id: uid('vit'),
      vitNumber: get(iNum) || `ROW-${r}`,
      cveId: cveId || 'UNKNOWN-CVE',
      configurationItem: get(iCi) || 'Unassigned Asset',
      riskRating: normalizeSeverity(get(iRisk)),
      assignmentGroup: get(iGroup) || 'Unassigned',
      state: get(iState) || 'Open',
      packageName: pkg,
      ecosystem: inferEcosystem(pkg),
      detectedVersion: cleanSemver(get(iVer)),
      fixedVersion: cleanSemver(get(iFix)) || undefined,
      dueDate: get(iDue) || undefined,
      firstFound: get(iFirst) || undefined,
      sourceFile: filename,
    });
  }

  return records;
}
