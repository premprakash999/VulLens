import { agenticRoleOf, detectAgenticComponents } from '@/src/lib/agentic-detection';
import { assessFinding, parseAivssVector } from '@/src/lib/aivss';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  ParsedPackage,
  RadarVulnerability,
  TriageNote,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

export function triggerDownload(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Neutralizes spreadsheet CSV formula injection (OWASP CSV Injection defense).
 * Strips control chars and prefixes any formula-triggering cell (=, +, -, @, |) with a single quote.
 */
export function sanitizeCsvCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const cleaned = raw
    .replace(/^\uFEFF/, '')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/\r?\n/g, ' ')
    .trim();
  const safe = /^[=+\-@\t\r|]/.test(cleaned) ? `'${cleaned}` : cleaned;
  if (safe.includes(',') || safe.includes('"')) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

/**
 * Escapes untrusted text for Markdown table cells so uploaded CSV/advisory values
 * cannot break table structure or inject deceptive Markdown links/formatting.
 */
export function escapeMarkdownCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  return raw
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/\r?\n/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .trim();
}

function resolveAgenticProfile(agenticProfile?: AgenticProfileSetting | null) {
  if (!agenticProfile) return null;
  const res = parseAivssVector(agenticProfile.vector);
  return res.ok ? res.profile : null;
}

export function buildFindingsCsvString(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  agenticProfile?: AgenticProfileSetting | null
): string {
  const parsedAgentic = resolveAgenticProfile(agenticProfile);
  const headers = [
    'Severity',
    'CVSS',
    ...(parsedAgentic ? ['AIVSS', 'AIVSS Effect Class', 'AIVSS Vector'] : []),
    'CVE',
    'Repository / Source',
    'Vulnerability Type',
    'Package',
    'Ecosystem',
    'Scope',
    'Lifecycle',
    'First Found',
    'Age (Days)',
    'SLA Due Date',
    'Fix Effort',
    'Git Manifest Version',
    'Artifact Version',
    'Fixed Version',
    'CISA KEV',
    'ServiceNow VIT',
    'Configuration Item',
    'Assignment Group',
    'OWASP Top 10',
    'OWASP ASVS',
    'Triage Status',
    'Local Triage Notes',
  ];

  const rows = findings.map((f) => {
    const note = triageNotes[f.id];
    const aivss = parsedAgentic ? assessFinding(f, parsedAgentic) : null;
    const aivssScoreCell = aivss
      ? aivss.provisional
        ? `${aivss.aivssMin.toFixed(1)}-${aivss.aivssMax.toFixed(1)}`
        : aivss.aivss.toFixed(1)
      : '';
    const repoSource = f.vitRecord?.configurationItem
      ? f.manifestSource || f.artifactSource
        ? `${f.vitRecord.configurationItem} (${f.manifestSource || f.artifactSource})`
        : f.vitRecord.configurationItem
      : f.manifestSource || f.artifactSource || `${f.ecosystem} Workspace`;
    const vulnType =
      f.lifecycleState === 'BASE_IMAGE_RISK'
        ? 'Container Base Image'
        : f.lifecycleState === 'BUILD_DRIFT'
        ? 'Build Drift (Stale Artifact)'
        : f.scope === 'dev'
        ? 'Dev / Test Dependency'
        : f.lifecycleState === 'ACTIVE_VIT'
        ? 'Runtime Dependency (Active VIT)'
        : 'Runtime Dependency (Pre-VIT)';
    return [
      f.severity,
      f.cvssScore.toFixed(1),
      ...(aivss ? [aivssScoreCell, aivss.effectClass, aivss.agenticVector] : []),
      f.cveId,
      repoSource,
      vulnType,
      f.packageName,
      f.ecosystem,
      f.scope,
      f.lifecycleState,
      f.firstFoundAt || '',
      String(f.agingDays ?? 0),
      f.slaDueDate || '',
      f.fixEffort || '',
      f.manifestVersion || '',
      f.artifactVersion || '',
      f.fixedVersion || '',
      f.kevEntry ? `YES (Due ${f.kevEntry.dueDate})` : 'NO',
      f.vitRecord?.vitNumber || '',
      f.vitRecord?.configurationItem || '',
      f.vitRecord?.assignmentGroup || '',
      f.owaspCategory,
      f.owaspAsvs || '',
      note?.status || 'OPEN',
      note?.note || '',
    ]
      .map(sanitizeCsvCell)
      .join(',');
  });

  return [headers.map(sanitizeCsvCell).join(','), ...rows].join('\n');
}

export function exportFindingsToCsv(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  agenticProfile?: AgenticProfileSetting | null
): void {
  const csv = buildFindingsCsvString(findings, triageNotes, agenticProfile);
  const dateStamp = new Date().toISOString().slice(0, 10);
  triggerDownload(csv, `vulnlens-findings-${dateStamp}.csv`, 'text/csv;charset=utf-8');
}

export function exportFindingsToJson(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>
): void {
  const payload = {
    exportedAt: new Date().toISOString(),
    generator: 'VulnLens Local Workbench (100% Client-Side)',
    totalFindings: findings.length,
    findings: findings.map((f) => ({
      ...f,
      triage: triageNotes[f.id] || { status: 'OPEN', note: '' },
    })),
  };
  const dateStamp = new Date().toISOString().slice(0, 10);
  triggerDownload(
    JSON.stringify(payload, null, 2),
    `vulnlens-findings-${dateStamp}.json`,
    'application/json'
  );
}

export function buildIssueMarkdownForFinding(
  item: CorrelatedFinding | RadarVulnerability,
  target: 'github' | 'ado',
  triageNote?: TriageNote
): string {
  const isRepoFinding = 'lifecycleState' in item;
  const fixed = item.fixedVersion || 'Upgrade to patched version';
  const epssStr =
    typeof item.epssScore === 'number'
      ? `${(item.epssScore * 100).toFixed(1)}% (P${(item.epssPercentile ?? 90).toFixed(0)})${
          'epssSource' in item && item.epssSource === 'FIRST_LIVE' ? ' [live FIRST.org]' : ' [estimated]'
        }`
      : 'N/A';

  const headerPrefix = target === 'ado' ? '### Security Work Item' : '## Security Advisory Remediation';
  const lines: string[] = [
    `${headerPrefix}: ${escapeMarkdownCell(item.cveId)} — \`${escapeMarkdownCell(item.packageName)}\``,
    ``,
    `| Field | Value |`,
    `| --- | --- |`,
    `| **Severity / CVSS** | **${escapeMarkdownCell(item.severity)}** (${item.cvssScore.toFixed(1)}) |`,
    `| **EPSS Exploit Probability** | ${escapeMarkdownCell(epssStr)} |`,
    `| **Ecosystem** | ${escapeMarkdownCell(item.ecosystem)} |`,
    `| **CISA KEV** | ${item.kevEntry ? `YES — Due ${escapeMarkdownCell(item.kevEntry.dueDate)} (Ransomware: ${escapeMarkdownCell(item.kevEntry.knownRansomwareCampaignUse)})` : 'No'} |`,
    `| **OWASP Top 10 / ASVS** | ${escapeMarkdownCell(item.owaspCategory)} (${escapeMarkdownCell(item.owaspName)}) · ${escapeMarkdownCell(item.owaspAsvs || 'ASVS 5.0 V15.1')} |`,
    `| **CWE** | ${escapeMarkdownCell(item.cweIds.join(', '))} |`,
    `| **Target Patched Version** | \`${escapeMarkdownCell(fixed)}\` |`,
  ];

  if (isRepoFinding) {
    lines.push(`| **Lifecycle State** | \`${escapeMarkdownCell(item.lifecycleState)}\` |`);
    if (item.vitRecord) {
      lines.push(
        `| **ServiceNow VIT** | ${escapeMarkdownCell(item.vitRecord.vitNumber)} · CI: \`${escapeMarkdownCell(item.vitRecord.configurationItem)}\` · Group: ${escapeMarkdownCell(item.vitRecord.assignmentGroup)} |`
      );
    }
  } else {
    lines.push(`| **Affected Range** | \`${escapeMarkdownCell(item.affectedRange)}\` |`);
    lines.push(`| **Intel Source** | ${escapeMarkdownCell(item.source)} |`);
  }

  lines.push(``, `### Summary`, escapeMarkdownCell(item.summary), ``);

  if (isRepoFinding && item.manifestDiff) {
    lines.push(`### Recommended Patch (\`${escapeMarkdownCell(item.manifestDiff.filename)}\`)`, '```diff');
    item.manifestDiff.before.split('\n').forEach((l) => lines.push(`- ${l}`));
    item.manifestDiff.after.split('\n').forEach((l) => lines.push(`+ ${l}`));
    lines.push('```', '');
  }

  if (triageNote?.note) {
    lines.push(
      `### Triage Notes (${escapeMarkdownCell(triageNote.status)})`,
      escapeMarkdownCell(triageNote.note),
      ''
    );
  }

  lines.push(
    `### Acceptance Criteria`,
    `- [ ] Upgrade \`${escapeMarkdownCell(item.packageName)}\` to \`${escapeMarkdownCell(fixed)}\` and verify lockfile / container rebuild`,
    `- [ ] Re-scan artifact to confirm zero build drift`,
    `- [ ] Close associated ServiceNow VIT / AppSec tracking ticket`
  );

  return lines.join('\n');
}

export function exportSingleIssueMarkdown(
  item: CorrelatedFinding | RadarVulnerability,
  target: 'github' | 'ado',
  triageNote?: TriageNote
): void {
  const md = buildIssueMarkdownForFinding(item, target, triageNote);
  const slug = item.cveId.toLowerCase().replace(/[^a-z0-9-]/g, '');
  triggerDownload(md, `vulnlens-${target}-${slug}.md`, 'text/markdown;charset=utf-8');
}

export function exportSingleFindingJson(
  item: CorrelatedFinding | RadarVulnerability,
  triageNote?: TriageNote
): void {
  const slug = item.cveId.toLowerCase().replace(/[^a-z0-9-]/g, '');
  triggerDownload(
    JSON.stringify({ exportedAt: new Date().toISOString(), item, triageNote: triageNote || null }, null, 2),
    `vulnlens-${slug}.json`,
    'application/json'
  );
}

export function exportActionPlanToMarkdown(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  agenticProfile?: AgenticProfileSetting | null
): void {
  const dateStamp = new Date().toISOString().slice(0, 10);
  const parsedAgentic = resolveAgenticProfile(agenticProfile);
  const kevCount = findings.filter((f) => f.kevEntry).length;
  const earlyCount = findings.filter((f) => f.lifecycleState === 'PREDICTED_EARLY').length;
  const driftCount = findings.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length;
  const baseImgCount = findings.filter((f) => f.lifecycleState === 'BASE_IMAGE_RISK').length;

  const lines: string[] = [
    `# VulnLens Remediation Action Plan`,
    ``,
    `Generated locally in browser on ${new Date().toISOString()} (100% Browser-Local · Zero-Backend Export).`,
    ``,
    `## Executive Summary`,
    `- **Filtered Findings:** ${findings.length}`,
    `- **CISA KEV Active Exploits:** ${kevCount}`,
    `- **Predicted Early Warnings (Pre-VIT):** ${earlyCount}`,
    `- **Build Drift (Patched in Git, Stale in Prod):** ${driftCount}`,
    `- **Container Base Image Risks:** ${baseImgCount}`,
    ...(parsedAgentic && agenticProfile
      ? [`- **OWASP AIVSS v1.0 Agentic Profile:** \`${escapeMarkdownCell(agenticProfile.vector)}\``]
      : []),
    ``,
    `## Prioritized Remediation Queue`,
    ``,
    `| Priority | CVE / Advisory | Package | Ecosystem | Lifecycle | Manifest -> Artifact -> Fixed | CISA KEV | ServiceNow VIT | OWASP Top 10 / ASVS |`,
    `| --- | --- | --- | --- | --- | --- | --- | --- | --- |`,
  ];

  for (const f of findings) {
    const aivss = parsedAgentic ? assessFinding(f, parsedAgentic) : null;
    const aivssTag = aivss
      ? ` · AIVSS ${
          aivss.provisional
            ? `${aivss.aivssMin.toFixed(1)}–${aivss.aivssMax.toFixed(1)}`
            : aivss.aivss.toFixed(1)
        } (${aivss.effectClass})`
      : '';
    const pathStr = `${escapeMarkdownCell(f.manifestVersion || '—')} -> ${escapeMarkdownCell(f.artifactVersion || f.vitVersion || '—')} -> ${escapeMarkdownCell(f.fixedVersion || 'TBD')}`;
    const kevStr = f.kevEntry
      ? `YES (Due ${escapeMarkdownCell(f.kevEntry.dueDate)}, Ransomware: ${escapeMarkdownCell(f.kevEntry.knownRansomwareCampaignUse)})`
      : 'No';
    const vitStr = f.vitRecord
      ? `${escapeMarkdownCell(f.vitRecord.vitNumber)} (${escapeMarkdownCell(f.vitRecord.state)})`
      : 'Pre-VIT';
    lines.push(
      `| **${escapeMarkdownCell(f.severity)}** (${f.cvssScore.toFixed(1)}${aivssTag}) | \`${escapeMarkdownCell(f.cveId)}\` | \`${escapeMarkdownCell(f.packageName)}\` | ${escapeMarkdownCell(f.ecosystem)} | \`${escapeMarkdownCell(f.lifecycleState)}\` | \`${pathStr}\` | ${kevStr} | ${vitStr} | ${escapeMarkdownCell(f.owaspCategory)} |`
    );
  }

  lines.push(``, `## Actionable Remediation Diffs & Triage Notes`, ``);

  for (const f of findings) {
    const note = triageNotes[f.id];
    const aivss = parsedAgentic ? assessFinding(f, parsedAgentic) : null;
    lines.push(
      `### ${escapeMarkdownCell(f.cveId)} — ${escapeMarkdownCell(f.packageName)} (${escapeMarkdownCell(f.severity)}, ${escapeMarkdownCell(f.lifecycleState)})`
    );
    if (aivss) {
      const scoreRange = aivss.provisional
        ? `${aivss.aivssMin.toFixed(1)}–${aivss.aivssMax.toFixed(1)} (provisional)`
        : aivss.aivss.toFixed(1);
      lines.push(
        `- **OWASP AIVSS v1.0:** ${scoreRange} (${aivss.band}) · Effect Class \`${aivss.effectClass}\` · ${aivss.asi} · Vector \`${escapeMarkdownCell(aivss.agenticVector)}\`${aivss.approximate ? ' (approximate from non-v4 CVSS)' : ''}`
      );
    }
    lines.push(
      `- **OWASP / ASVS / CWE:** ${escapeMarkdownCell(f.owaspCategory)} (${escapeMarkdownCell(f.owaspName)}) · ${escapeMarkdownCell(f.owaspAsvs || 'ASVS 5.0 V15.1')} · ${escapeMarkdownCell(f.cweIds.join(', '))}`
    );
    if (f.kevEntry) {
      lines.push(
        `- **CISA KEV Directive:** Due ${escapeMarkdownCell(f.kevEntry.dueDate)} · Known Ransomware Use: ${escapeMarkdownCell(f.kevEntry.knownRansomwareCampaignUse)} · ${escapeMarkdownCell(f.kevEntry.requiredAction)}`
      );
    }
    if (f.vitRecord) {
      lines.push(
        `- **ServiceNow VIT:** ${escapeMarkdownCell(f.vitRecord.vitNumber)} · CI: \`${escapeMarkdownCell(f.vitRecord.configurationItem)}\` · Group: ${escapeMarkdownCell(f.vitRecord.assignmentGroup)} · State: ${escapeMarkdownCell(f.vitRecord.state)}`
      );
    }
    lines.push(`- **Assessment:** ${escapeMarkdownCell(f.summary)}`);
    if (f.manifestDiff) {
      lines.push(``, `**Recommended Upgrade (\`${escapeMarkdownCell(f.manifestDiff.filename)}\`):**`, '```diff');
      f.manifestDiff.before.split('\n').forEach((l) => lines.push(`- ${l}`));
      f.manifestDiff.after.split('\n').forEach((l) => lines.push(`+ ${l}`));
      lines.push('```');
    }
    if (note?.note || note?.status) {
      lines.push(
        `- **Local Triage Note (${escapeMarkdownCell(note.status || 'OPEN')}):** ${escapeMarkdownCell(note.note || 'No additional notes.')}`
      );
    }
    lines.push(``);
  }

  triggerDownload(
    lines.join('\n'),
    `vulnlens-remediation-plan-${dateStamp}.md`,
    'text/markdown;charset=utf-8'
  );
}

export function exportWorkspaceSnapshot(snapshot: WorkspaceSnapshot): void {
  const dateStamp = new Date().toISOString().slice(0, 10);
  triggerDownload(
    JSON.stringify(snapshot, null, 2),
    `vulnlens-workspace-${dateStamp}.json`,
    'application/json'
  );
}

/**
 * Builds a concise plain-text Executive Summary for findings meeting or exceeding a CVSS threshold (e.g., >= 8.0 or >= 9.0).
 * Useful for Slack/Teams alerts or pre-filled local mailto: email drafts without any backend or SMTP credentials.
 */
export function buildThresholdSummaryText(
  findings: CorrelatedFinding[],
  threshold: number,
  workspaceName = 'VulnLens Local Repo Scan'
): string {
  const highRisk = findings
    .filter((f) => f.cvssScore >= threshold || Boolean(f.kevEntry))
    .sort((a, b) => b.cvssScore - a.cvssScore);

  const kevCount = highRisk.filter((f) => Boolean(f.kevEntry)).length;
  const earlyCount = highRisk.filter((f) => f.lifecycleState === 'PREDICTED_EARLY').length;
  const driftCount = highRisk.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length;
  const dateStr = new Date().toISOString().slice(0, 10);

  const lines: string[] = [
    `[VulnLens Security Summary] ${workspaceName} (${dateStr})`,
    `Alert Threshold: CVSS >= ${threshold.toFixed(1)} (or CISA KEV)`,
    `Total High-Risk Findings: ${highRisk.length} | CISA KEV: ${kevCount} | Pre-VIT Early Warnings: ${earlyCount} | Build Drift: ${driftCount}`,
    ``,
  ];

  if (highRisk.length === 0) {
    lines.push(`No findings met or exceeded CVSS ${threshold.toFixed(1)}.`);
    return lines.join('\n');
  }

  lines.push(`Top Priority Findings:`);
  for (const f of highRisk.slice(0, 10)) {
    const kevTag = f.kevEntry ? ` [CISA KEV Due ${f.kevEntry.dueDate}]` : '';
    const vitTag = f.vitRecord ? ` | ${f.vitRecord.vitNumber}` : ' | Pre-VIT';
    const fixStr = f.fixedVersion ? ` -> Upgrade to ${f.fixedVersion}` : '';
    lines.push(
      `- ${f.cveId} (CVSS ${f.cvssScore.toFixed(1)} ${f.severity})${kevTag}: ${f.packageName} (${f.manifestVersion || f.artifactVersion || 'detected'}${fixStr})${vitTag}`
    );
  }

  if (highRisk.length > 10) {
    lines.push(`...and ${highRisk.length - 10} more high-risk findings in the full report.`);
  }

  lines.push(``, `Generated 100% locally in browser by VulnLens (Zero-Backend).`);
  return lines.join('\n');
}

export function buildMailtoSummaryUrl(
  findings: CorrelatedFinding[],
  threshold: number,
  recipient = ''
): string {
  const safeRecipient = recipient.replace(/[\r\n<>'"\s]/g, '').slice(0, 200);
  const highRiskCount = findings.filter(
    (f) => f.cvssScore >= threshold || Boolean(f.kevEntry)
  ).length;
  const subject = `[VulnLens Alert] ${highRiskCount} Vulnerability Finding${highRiskCount === 1 ? '' : 's'} with CVSS >= ${threshold.toFixed(1)}`;
  const rawBody = buildThresholdSummaryText(findings, threshold).replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  const body =
    rawBody.length > 1500
      ? `${rawBody.slice(0, 1460)}\n...\n(Download full Summary Report .md for complete list)`
      : rawBody;
  return `mailto:${encodeURIComponent(safeRecipient)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

export function exportExecutiveSummaryReport(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  threshold: number
): void {
  const dateStamp = new Date().toISOString().slice(0, 10);
  const highRisk = findings
    .filter((f) => f.cvssScore >= threshold || Boolean(f.kevEntry))
    .sort((a, b) => b.cvssScore - a.cvssScore);

  const lines: string[] = [
    `# VulnLens High-Severity Summary Report (CVSS >= ${threshold.toFixed(1)})`,
    ``,
    `- **Generated:** ${new Date().toISOString()} (100% Browser-Local · Zero-Backend)`,
    `- **Alert Threshold:** CVSS >= ${threshold.toFixed(1)} or CISA KEV`,
    `- **High-Risk Findings Matched:** ${highRisk.length} of ${findings.length} total findings`,
    `- **Active Exploits (CISA KEV):** ${highRisk.filter((f) => Boolean(f.kevEntry)).length}`,
    `- **Predicted Early Warnings (Pre-VIT):** ${highRisk.filter((f) => f.lifecycleState === 'PREDICTED_EARLY').length}`,
    `- **Build Drift (Stale Prod Artifacts):** ${highRisk.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length}`,
    ``,
    `## Actionable Summary Table`,
    ``,
    `| CVSS | Severity | CVE | Package | Current -> Patched | Lifecycle | KEV / SLA Due | Owner / Group | Status |`,
    `| --- | --- | --- | --- | --- | --- | --- | --- | --- |`,
  ];

  for (const f of highRisk) {
    const note = triageNotes[f.id];
    const currentVer = escapeMarkdownCell(f.manifestVersion || f.artifactVersion || '—');
    const due = escapeMarkdownCell(f.kevEntry?.dueDate || f.vitRecord?.dueDate || 'Next Sprint');
    const owner = escapeMarkdownCell(note?.owner || f.vitRecord?.assignmentGroup || 'Unassigned');
    const status = escapeMarkdownCell(note?.status || f.vitRecord?.state || 'OPEN');
    lines.push(
      `| **${f.cvssScore.toFixed(1)}** | ${escapeMarkdownCell(f.severity)} | \`${escapeMarkdownCell(f.cveId)}\` | \`${escapeMarkdownCell(f.packageName)}\` | \`${currentVer}\` -> \`${escapeMarkdownCell(f.fixedVersion || 'Verify')}\` | ${escapeMarkdownCell(f.lifecycleState)} | ${f.kevEntry ? `KEV (${due})` : due} | ${owner} | ${status} |`
    );
  }

  triggerDownload(
    lines.join('\n'),
    `vulnlens-summary-cvss-${threshold.toFixed(1)}-${dateStamp}.md`,
    'text/markdown;charset=utf-8'
  );
}

/**
 * Builds an OASIS SARIF 2.1.0 report object for GitHub Code Scanning,
 * Azure DevOps Advanced Security, Checkmarx, and AppScan workflows.
 */
export function buildSarifReportPayload(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  agenticProfile?: AgenticProfileSetting | null
): Record<string, unknown> {
  const parsedAgentic = resolveAgenticProfile(agenticProfile);
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Array<Record<string, unknown>> = [];

  const sarifLevel = (sev: CorrelatedFinding['severity']): 'error' | 'warning' | 'note' => {
    if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
    if (sev === 'MEDIUM') return 'warning';
    return 'note';
  };

  for (const f of findings) {
    const ruleId = f.cveId || f.advisoryId;
    const aivss = parsedAgentic ? assessFinding(f, parsedAgentic) : null;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: `${f.packageName} (${f.ecosystem})`,
        shortDescription: { text: f.title || `${ruleId} in ${f.packageName}` },
        fullDescription: { text: f.summary || f.title },
        help: {
          text: `Upgrade ${f.packageName} to ${f.fixedVersion || 'patched release'}. OWASP: ${f.owaspCategory} (${f.owaspName}).`,
        },
        properties: {
          'security-severity': f.cvssScore.toFixed(1),
          precision: 'high',
          tags: [
            'security',
            f.owaspCategory,
            ...(f.cweIds || []),
            ...(f.kevEntry ? ['CISA-KEV'] : []),
            ...(aivss ? ['OWASP-AIVSS', aivss.asi] : []),
          ],
        },
      });
    }

    const note = triageNotes[f.id];
    const aivssSuffix = aivss
      ? `, AIVSS ${
          aivss.provisional
            ? `${aivss.aivssMin.toFixed(1)}-${aivss.aivssMax.toFixed(1)}`
            : aivss.aivss.toFixed(1)
        } [${aivss.effectClass}]`
      : '';
    results.push({
      ruleId,
      level: sarifLevel(f.severity),
      message: {
        text: `${ruleId} (${f.severity}, CVSS ${f.cvssScore.toFixed(1)}${aivssSuffix}) in ${f.packageName}@${
          f.manifestVersion || f.artifactVersion || 'detected'
        }. Target fix: ${f.fixedVersion || 'Verify patched release'}. Lifecycle: ${f.lifecycleState}.`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: f.manifestSource || f.artifactSource || 'dependencies',
            },
          },
        },
      ],
      properties: {
        ecosystem: f.ecosystem,
        packageName: f.packageName,
        lifecycleState: f.lifecycleState,
        cisaKev: Boolean(f.kevEntry),
        serviceNowVit: f.vitRecord?.vitNumber || null,
        triageStatus: note?.status || 'OPEN',
        triageOwner: note?.owner || f.vitRecord?.assignmentGroup || null,
        ...(aivss
          ? {
              aivssScore: aivss.aivss,
              aivssRange: [aivss.aivssMin, aivss.aivssMax],
              aivssEffectClass: aivss.effectClass,
              aivssVector: aivss.agenticVector,
              aivssAsi: aivss.asi,
              aivssApproximate: aivss.approximate,
            }
          : {}),
      },
    });
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'VulnLens',
            informationUri: 'https://github.com/stackguard-gman/VulLens',
            version: '2.2.0',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Exports findings in OASIS SARIF 2.1.0 format for direct upload to GitHub Code Scanning,
 * Azure DevOps Advanced Security, Checkmarx, and AppScan workflows.
 */
export function exportFindingsToSarif(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  agenticProfile?: AgenticProfileSetting | null
): void {
  const dateStamp = new Date().toISOString().slice(0, 10);
  const sarif = buildSarifReportPayload(findings, triageNotes, agenticProfile);

  triggerDownload(
    JSON.stringify(sarif, null, 2),
    `vulnlens-scan-${dateStamp}.sarif`,
    'application/sarif+json;charset=utf-8'
  );
}

/**
 * CycloneDX rating for a finding. The method names the CVSS version the score really came from;
 * a bare score or an estimate is "other", so consumers never mistake it for a computed CVSS score.
 */
export function cycloneDxRating(f: Pick<CorrelatedFinding, 'cvssScore' | 'cvssVector' | 'cvssSource' | 'severity'>): {
  score: number;
  severity: string;
  method: 'CVSSv4' | 'CVSSv31' | 'CVSSv3' | 'other';
  vector?: string;
} {
  const vector = f.cvssSource === 'CVSS_VECTOR' ? f.cvssVector?.trim() : undefined;
  const method = vector?.startsWith('CVSS:4.0/')
    ? 'CVSSv4'
    : vector?.startsWith('CVSS:3.1/')
      ? 'CVSSv31'
      : vector?.startsWith('CVSS:3.0/')
        ? 'CVSSv3'
        : 'other';
  return {
    score: Number(f.cvssScore.toFixed(1)),
    severity: f.severity.toLowerCase(),
    method,
    ...(method !== 'other' && vector ? { vector } : {}),
  };
}

/**
 * Builds a standards-compliant CycloneDX 1.6 SBOM + VEX + AI-BOM document payload
 * compatible with JFrog Xray, OWASP Dependency-Track, and enterprise compliance pipelines.
 */
export function buildCycloneDxSbomVexPayload(
  packages: ParsedPackage[],
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  agenticProfile?: AgenticProfileSetting | null
): Record<string, unknown> {
  const parsedAgentic = resolveAgenticProfile(agenticProfile);
  const aiDetection = detectAgenticComponents(packages);
  const detectedAiSet = new Set(
    aiDetection.components.map((c) => `${c.ecosystem}:${c.name.trim().toLowerCase()}`)
  );

  const purlType = (eco: ParsedPackage['ecosystem']): string => {
    switch (eco) {
      case 'Maven':
        return 'maven';
      case 'npm':
        return 'npm';
      case 'PyPI':
        return 'pypi';
      case 'Go':
        return 'golang';
      case 'crates.io':
        return 'cargo';
      case 'NuGet':
        return 'nuget';
      case 'Docker':
        return 'docker';
      case 'Debian':
        return 'deb';
      case 'Alpine':
        return 'apk';
      case 'Packagist':
        return 'composer';
      case 'RubyGems':
        return 'gem';
      case 'GitHub Actions':
        return 'github';
      case 'Cloud / IaC':
      default:
        return 'generic';
    }
  };

  const makePurl = (eco: ParsedPackage['ecosystem'], name: string, version: string) => {
    const type = purlType(eco);
    const normalizedName = eco === 'Maven' ? name.replace(/:/g, '/') : name;
    return `pkg:${type}/${normalizedName}@${version || 'unknown'}`;
  };

  const vexStateMap: Readonly<Record<string, string>> = {
    OPEN: 'exploitable',
    IN_PROGRESS: 'in_triage',
    MITIGATED: 'resolved',
    ACCEPTED_RISK: 'exploitable',
    FALSE_POSITIVE: 'false_positive',
  };

  const components = packages.map((p) => {
    const purl = makePurl(p.ecosystem, p.name, p.version);
    const aiRole = agenticRoleOf(p.ecosystem, p.name);
    const isAi = Boolean(aiRole) || detectedAiSet.has(`${p.ecosystem}:${p.name.trim().toLowerCase()}`);
    return {
      type: p.ecosystem === 'Docker' ? 'container' : 'library',
      'bom-ref': purl,
      name: p.name,
      version: p.version,
      scope: p.scope === 'dev' ? 'optional' : 'required',
      purl,
      properties: [
        { name: 'vulnlens:sourceFile', value: p.sourceFile },
        { name: 'vulnlens:ecosystem', value: p.ecosystem },
        ...(isAi
          ? [
              { name: 'vulnlens:aiComponent', value: 'true' },
              ...(aiRole ? [{ name: 'vulnlens:aiRole', value: aiRole }] : []),
            ]
          : []),
      ],
    };
  });

  const vulnerabilities = findings.map((f) => {
    const note = triageNotes[f.id];
    const purl = makePurl(f.ecosystem, f.packageName, f.manifestVersion || f.artifactVersion || 'detected');
    const aivss = parsedAgentic ? assessFinding(f, parsedAgentic) : null;
    const ratings: Array<Record<string, unknown>> = [cycloneDxRating(f)];
    if (aivss) {
      ratings.push({
        source: { name: 'OWASP AIVSS v1.0', url: 'https://aivss.owasp.org/' },
        score: Number(aivss.aivss.toFixed(1)),
        severity: aivss.band.toLowerCase(),
        method: 'other',
        vector: aivss.agenticVector,
      });
    }
    return {
      id: f.cveId || f.advisoryId,
      source: { name: f.advisorySource },
      ratings,
      cwes: f.cweIds
        .map((c) => Number.parseInt(c.replace(/[^0-9]/g, ''), 10))
        .filter((n) => Number.isFinite(n)),
      description: f.summary,
      recommendation: f.fixedVersion
        ? `Upgrade ${f.packageName} to ${f.fixedVersion} (${f.fixEffort}).`
        : `Review advisory and remediate ${f.packageName}.`,
      analysis: {
        state: vexStateMap[note?.status || 'OPEN'] || 'exploitable',
        ...(note?.vexJustification ? { justification: note.vexJustification } : {}),
        ...(note?.status === 'ACCEPTED_RISK' ? { response: ['will_not_fix'] } : {}),
        detail:
          [
            note?.note || `Lifecycle: ${f.lifecycleState}`,
            note?.waiverExpiresAt ? `Waiver expires: ${note.waiverExpiresAt}` : '',
          ]
            .filter(Boolean)
            .join(' · '),
      },
      ...(aivss
        ? {
            properties: [
              { name: 'vulnlens:aivss:score', value: aivss.aivss.toFixed(1) },
              { name: 'vulnlens:aivss:effectClass', value: aivss.effectClass },
              { name: 'vulnlens:aivss:asi', value: aivss.asi },
              { name: 'vulnlens:aivss:vector', value: aivss.agenticVector },
            ],
          }
        : {}),
      affects: [{ ref: purl }],
    };
  });

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'VulnLens',
            version: '2.2.0',
          },
        ],
      },
    },
    components,
    vulnerabilities,
  };
}

/**
 * Exports a standards-compliant CycloneDX 1.6 SBOM + VEX + AI-BOM document (.cdx.json)
 * compatible with JFrog Xray, OWASP Dependency-Track, and enterprise compliance pipelines.
 */
export function exportCycloneDxSbomVex(
  packages: ParsedPackage[],
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  agenticProfile?: AgenticProfileSetting | null
): void {
  const dateStamp = new Date().toISOString().slice(0, 10);
  const cdx = buildCycloneDxSbomVexPayload(packages, findings, triageNotes, agenticProfile);

  triggerDownload(
    JSON.stringify(cdx, null, 2),
    `vulnlens-sbom-vex-${dateStamp}.cdx.json`,
    'application/vnd.cyclonedx+json;charset=utf-8'
  );
}

/**
 * Exports active Global Threat Radar / Live Global Search advisories to CSV
 * with repo-impact tagging and OWASP CSV formula injection neutralization.
 */
export function exportRadarToCsv(
  radarItems: RadarVulnerability[],
  repoCveSet: Set<string>,
  repoPackageSet: Set<string>,
  label = 'global-radar'
): void {
  const headers = [
    'Severity',
    'CVSS',
    'EPSS %',
    'CVE / Advisory',
    'Source',
    'Ecosystem',
    'Package',
    'Repo Impact',
    'CISA KEV',
    'Affected Range',
    'Fixed Version',
    'OWASP Top 10',
    'Published',
    'Summary',
  ];

  const rows = radarItems.map((item) => {
    const cveHit = repoCveSet.has(item.cveId.toUpperCase());
    const pkgLower = item.packageName.toLowerCase();
    const pkgArtifact = pkgLower.includes(':') ? pkgLower.split(':')[1] : pkgLower;
    const pkgHit = !cveHit && (repoPackageSet.has(pkgLower) || repoPackageSet.has(pkgArtifact));
    const impact = cveHit ? 'IMPACTED IN REPO (CVE)' : pkgHit ? 'PACKAGE IN REPO' : 'Global Watchlist';

    return [
      item.severity,
      item.cvssScore.toFixed(1),
      (item.epssScore * 100).toFixed(1),
      item.cveId,
      item.source,
      item.ecosystem,
      item.packageName,
      impact,
      item.kevEntry ? `YES (Due ${item.kevEntry.dueDate})` : 'NO',
      item.affectedRange,
      item.fixedVersion || '',
      item.owaspCategory,
      item.publishedAt.slice(0, 10),
      item.summary,
    ]
      .map(sanitizeCsvCell)
      .join(',');
  });

  const csv = [headers.map(sanitizeCsvCell).join(','), ...rows].join('\n');
  const dateStamp = new Date().toISOString().slice(0, 10);
  const safeLabel = label.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '') || 'global-radar';
  triggerDownload(csv, `vulnlens-${safeLabel}-${dateStamp}.csv`, 'text/csv;charset=utf-8');
}


