import { assessRepoFinding, formatAivssScore, gatingAivssScore, resolveAgenticProfile } from '@/src/lib/aivss';
import { isPqcAdvisoryId } from '@/src/lib/pqc-audit';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  PolicyConfig,
  PolicyEvaluationResult,
  PolicyViolation,
  TriageNote,
} from '@/src/types/vulnlens';

export const DEFAULT_POLICY: PolicyConfig = {
  id: 'policy-default',
  name: 'VulnLens Default Release Gate',
  failOnCisaKev: true,
  maxCvssThreshold: 8.0,
  minEpssForGate: 0,
  blockOnSlaOverdue: true,
  blockOnUnpinnedActions: true,
  blockOnEolBaseImages: true,
  blockOnMcpSecrets: false,
  blockOnUnpinnedMcp: false,
  blockOnInsecureMcpTransport: false,
  blockOnImmediatePqcCrypto: false,
  ignoreDevDependencies: true,
  respectValidWaivers: true,
};

const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;

/** Returns true when a finding is covered by an unexpired risk-acceptance / false-positive. */
export function isWaived(note: TriageNote | undefined, today: string): 'VALID' | 'EXPIRED' | 'NONE' {
  if (!note) return 'NONE';
  if (note.status === 'FALSE_POSITIVE' || note.status === 'MITIGATED') return 'VALID';
  if (note.status !== 'ACCEPTED_RISK') return 'NONE';
  if (note.waiverExpiresAt && ISO_DAY.test(note.waiverExpiresAt) && note.waiverExpiresAt < today) {
    return 'EXPIRED';
  }
  return 'VALID';
}

/** Validates and normalizes an untrusted policy JSON object (e.g. an imported .vulnlens-policy.json). */
export function parsePolicyConfig(raw: unknown): PolicyConfig {
  const r = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const bool = (k: keyof PolicyConfig, d: boolean) => (typeof r[k] === 'boolean' ? (r[k] as boolean) : d);
  const num = (k: keyof PolicyConfig, d: number, lo: number, hi: number) => {
    const v = r[k];
    return typeof v === 'number' && Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d;
  };
  const rawAivss = r.maxAivssThreshold;
  const maxAivssThreshold =
    typeof rawAivss === 'number' && Number.isFinite(rawAivss) && rawAivss > 0
      ? Math.min(10, Math.max(0.1, Number(rawAivss.toFixed(1))))
      : undefined;
  return {
    id: typeof r.id === 'string' ? r.id.slice(0, 64) : DEFAULT_POLICY.id,
    name: typeof r.name === 'string' ? r.name.slice(0, 120) : DEFAULT_POLICY.name,
    failOnCisaKev: bool('failOnCisaKev', DEFAULT_POLICY.failOnCisaKev),
    maxCvssThreshold: num('maxCvssThreshold', DEFAULT_POLICY.maxCvssThreshold, 0, 10),
    ...(maxAivssThreshold !== undefined ? { maxAivssThreshold } : {}),
    minEpssForGate: num('minEpssForGate', DEFAULT_POLICY.minEpssForGate, 0, 1),
    blockOnSlaOverdue: bool('blockOnSlaOverdue', DEFAULT_POLICY.blockOnSlaOverdue),
    blockOnUnpinnedActions: bool('blockOnUnpinnedActions', DEFAULT_POLICY.blockOnUnpinnedActions),
    blockOnEolBaseImages: bool('blockOnEolBaseImages', DEFAULT_POLICY.blockOnEolBaseImages),
    blockOnMcpSecrets: bool('blockOnMcpSecrets', DEFAULT_POLICY.blockOnMcpSecrets ?? false),
    blockOnUnpinnedMcp: bool('blockOnUnpinnedMcp', DEFAULT_POLICY.blockOnUnpinnedMcp ?? false),
    blockOnInsecureMcpTransport: bool(
      'blockOnInsecureMcpTransport',
      DEFAULT_POLICY.blockOnInsecureMcpTransport ?? false
    ),
    blockOnImmediatePqcCrypto: bool(
      'blockOnImmediatePqcCrypto',
      DEFAULT_POLICY.blockOnImmediatePqcCrypto ?? false
    ),
    ignoreDevDependencies: bool('ignoreDevDependencies', DEFAULT_POLICY.ignoreDevDependencies),
    respectValidWaivers: bool('respectValidWaivers', DEFAULT_POLICY.respectValidWaivers),
  };
}

export function evaluatePolicy(
  findings: CorrelatedFinding[],
  triageNotes: Record<string, TriageNote>,
  policy: PolicyConfig = DEFAULT_POLICY,
  today: string = new Date().toISOString().slice(0, 10),
  agenticProfile?: AgenticProfileSetting | null
): PolicyEvaluationResult {
  const violations: PolicyViolation[] = [];
  let waived = 0;
  let expired = 0;
  let evaluated = 0;
  const parsedAgentic = resolveAgenticProfile(agenticProfile);

  for (const f of findings) {
    if (policy.ignoreDevDependencies && f.scope === 'dev') continue;
    evaluated++;
    const waiver = isWaived(triageNotes[f.id], today);
    if (waiver === 'EXPIRED') {
      expired++;
      violations.push({
        rule: 'EXPIRED_WAIVER',
        findingId: f.id,
        cveId: f.cveId,
        packageName: f.packageName,
        reason: `Risk acceptance expired on ${triageNotes[f.id]?.waiverExpiresAt}`,
      });
    }
    if (policy.respectValidWaivers && waiver === 'VALID') {
      waived++;
      continue;
    }
    const add = (rule: PolicyViolation['rule'], reason: string) =>
      violations.push({ rule, findingId: f.id, cveId: f.cveId, packageName: f.packageName, reason });

    // PQC-readiness advisories carry an estimated CVSS score and no SLA of their own, so they block
    // a release only through the opt-in PQC rule, never through the CVSS / AIVSS / SLA gates.
    const upperId = (f.cveId || f.advisoryId || '').toUpperCase();
    if (isPqcAdvisoryId(upperId)) {
      if (policy.blockOnImmediatePqcCrypto && upperId === 'PQC-IMMEDIATE-MITIGATION') {
        add(
          'PQC_CRYPTO',
          `Deprecated cryptography requiring immediate mitigation per NSA/CISA Dec 2026 (${f.packageName})`
        );
      }
      continue;
    }

    if (policy.failOnCisaKev && f.kevEntry) add('CISA_KEV', 'Listed in CISA Known Exploited Vulnerabilities');
    if (
      f.cvssScore >= policy.maxCvssThreshold &&
      (f.epssScore ?? 0) >= policy.minEpssForGate
    ) {
      add('CVSS_EPSS_THRESHOLD', `CVSS ${f.cvssScore.toFixed(1)} ≥ ${policy.maxCvssThreshold}`);
    }
    if (
      parsedAgentic &&
      typeof policy.maxAivssThreshold === 'number' &&
      policy.maxAivssThreshold > 0
    ) {
      const aivss = assessRepoFinding(f, parsedAgentic);
      if (aivss && gatingAivssScore(aivss) >= policy.maxAivssThreshold) {
        add(
          'AIVSS_THRESHOLD',
          aivss.provisional
            ? `AIVSS up to ${aivss.aivssMax.toFixed(1)} ≥ ${policy.maxAivssThreshold} (provisional ${formatAivssScore(aivss)} [${aivss.effectClass}]; answer the "Not sure" profile questions to confirm)`
            : `AIVSS ${aivss.aivss.toFixed(1)} ≥ ${policy.maxAivssThreshold} [${aivss.effectClass}]`
        );
      }
    }
    if (policy.blockOnSlaOverdue && typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0) {
      add('SLA_OVERDUE', `SLA overdue by ${Math.abs(f.slaDaysRemaining)} day(s)`);
    }
    if (policy.blockOnUnpinnedActions && f.ecosystem === 'GitHub Actions' && /^GHA-/.test(f.cveId)) {
      add(
        'UNPINNED_ACTION',
        f.cveId.startsWith('GHA-UNPINNED')
          ? `Action ${f.packageName}@${f.artifactVersion || f.manifestVersion || '?'} is not pinned to a commit SHA`
          : `Workflow hardening: ${f.cveId}`
      );
    }
    if (policy.blockOnEolBaseImages && f.ecosystem === 'Docker' && f.baseImageDetail?.eolDate) {
      add('EOL_BASE_IMAGE', `Base image ${f.baseImageDetail.currentTag} is end-of-life`);
    }
    if (policy.blockOnMcpSecrets && upperId === 'MCP-HARDCODED-SECRET') {
      add('MCP_SECURITY', `Hardcoded secret detected in MCP configuration (${f.packageName})`);
    }
    if (policy.blockOnUnpinnedMcp && upperId === 'MCP-UNPINNED-NPX') {
      add('MCP_SECURITY', `Unpinned MCP server package ${f.packageName} executed without version pin`);
    }
    if (policy.blockOnInsecureMcpTransport && upperId === 'MCP-INSECURE-TRANSPORT') {
      add('MCP_SECURITY', `Plaintext HTTP transport configured for remote MCP server (${f.packageName})`);
    }
  }

  // De-duplicate identical rule/finding pairs.
  const seen = new Set<string>();
  const unique = violations.filter((v) => {
    const k = `${v.rule}|${v.findingId}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  const blocking = unique.filter((v) => v.rule !== 'EXPIRED_WAIVER').length;
  const status: PolicyEvaluationResult['status'] = blocking > 0 ? 'FAIL' : unique.length > 0 ? 'WARN' : 'PASS';
  return {
    status,
    policyName: policy.name,
    evaluatedFindings: evaluated,
    waivedFindings: waived,
    expiredWaivers: expired,
    violations: unique,
  };
}
