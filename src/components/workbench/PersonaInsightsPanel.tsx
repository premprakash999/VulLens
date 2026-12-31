import { useMemo, useRef, useState } from 'react';
import {
  Clock,
  Download,
  History,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  SlidersHorizontal,
  Upload,
  Wrench,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { Input } from '@/src/components/ui/input';
import { agenticRiskScore, resolveAgenticProfile } from '@/src/lib/aivss';
import { triggerDownload } from '@/src/lib/exporters';
import { DEFAULT_POLICY, evaluatePolicy, parsePolicyConfig } from '@/src/lib/policy-engine';
import { safeJsonParse } from '@/src/lib/sanitize';
import {
  areScanEntriesEquivalent,
  buildScanHistoryEntry,
  diffScanPosture,
  findExpiringWaivers,
  type ScanHistoryEntry,
} from '@/src/lib/scan-history';
import {
  buildTicketCsv,
  buildUpgradePlan,
} from '@/src/lib/upgrade-planner';
import { cn } from '@/src/lib/utils';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  ParsedPackage,
  PolicyConfig,
  TriageNote,
  UserRole,
} from '@/src/types/vulnlens';

interface Props {
  readonly role: UserRole;
  readonly findings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly policyConfig: PolicyConfig;
  readonly onUpdatePolicyConfig: (policy: PolicyConfig) => void;
  readonly agenticProfile?: AgenticProfileSetting | null;
  readonly scanHistory?: readonly ScanHistoryEntry[];
  readonly packageCount?: number;
  /** Parsed inventory, so the planner can tell folders, package managers and indirect dependencies apart. */
  readonly packages?: readonly ParsedPackage[];
  readonly onSelectFinding?: (finding: CorrelatedFinding) => void;
  readonly onFilterBySeverity?: (sev: string) => void;
  readonly onFilterByEcosystem?: (eco: string) => void;
  readonly onOpenFixPlan?: () => void;
}

const MAX_POLICY_FILE_BYTES = 64 * 1024;

const STATUS_STYLE = {
  PASS: { icon: ShieldCheck, cls: 'text-emerald-700 dark:text-emerald-400', label: 'GO' },
  WARN: { icon: ShieldAlert, cls: 'text-amber-700 dark:text-amber-400', label: 'GO (with warnings)' },
  FAIL: { icon: ShieldX, cls: 'text-red-700 dark:text-red-400', label: 'NO-GO' },
} as const;

const POLICY_TOGGLES: ReadonlyArray<{
  readonly key:
    | 'failOnCisaKev'
    | 'blockOnSlaOverdue'
    | 'blockOnUnpinnedActions'
    | 'blockOnEolBaseImages'
    | 'blockOnImmediatePqcCrypto'
    | 'ignoreDevDependencies'
    | 'respectValidWaivers';
  readonly label: string;
}> = [
  { key: 'failOnCisaKev', label: 'Fail on CISA KEV' },
  { key: 'blockOnSlaOverdue', label: 'Block SLA overdue' },
  { key: 'blockOnUnpinnedActions', label: 'Block unpinned GHA' },
  { key: 'blockOnEolBaseImages', label: 'Block EOL base images' },
  { key: 'blockOnImmediatePqcCrypto', label: 'Block deprecated crypto (NSA/CISA)' },
  { key: 'ignoreDevDependencies', label: 'Ignore dev deps' },
  { key: 'respectValidWaivers', label: 'Respect valid waivers' },
];

/** Persona-native decision panels (Dev upgrade planner, SecEng gate/quadrant, Architect posture, PO go/no-go, Manager posture trend). */
export function PersonaInsightsPanel({
  role,
  findings,
  triageNotes,
  policyConfig,
  onUpdatePolicyConfig,
  agenticProfile,
  scanHistory = [],
  packageCount = 0,
  packages,
  onSelectFinding,
  onFilterBySeverity,
  onFilterByEcosystem,
  onOpenFixPlan,
}: Props) {
  const [editorOpen, setEditorOpen] = useState(false);
  const [policyError, setPolicyError] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const findingById = useMemo(
    () => new Map(findings.map((f) => [f.id, f])),
    [findings]
  );

  const plan = useMemo(
    () => (role === 'po' ? buildUpgradePlan(findings, { packages, triageNotes }) : []),
    [role, findings, packages, triageNotes]
  );
  const policy = useMemo(
    () => evaluatePolicy(findings, triageNotes, policyConfig, undefined, agenticProfile),
    [findings, triageNotes, policyConfig, agenticProfile]
  );
  const agentic = useMemo(() => resolveAgenticProfile(agenticProfile), [agenticProfile]);
  const quadrant = useMemo(() => {
    const q = { urgent: 0, scheduled: 0, watch: 0, low: 0 };
    for (const f of findings) {
      // With an Agentic AI profile, "high" means CVSS or AIVSS (upper bound while provisional) ≥ 7.
      const highCvss = agenticRiskScore(f, agentic) >= 7;
      const highEpss = (f.epssScore ?? 0) >= 0.1 || !!f.kevEntry;
      if (highCvss && highEpss) q.urgent++;
      else if (highCvss) q.scheduled++;
      else if (highEpss) q.watch++;
      else q.low++;
    }
    return q;
  }, [findings, agentic]);
  const ecoCounts = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of findings) m.set(f.ecosystem, (m.get(f.ecosystem) || 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [findings]);

  const postureDiff = useMemo(() => {
    const liveEntry = buildScanHistoryEntry({
      findings,
      triageNotes,
      documentCount: 1,
      packageCount,
    });
    const baseline =
      scanHistory.find((entry) => !areScanEntriesEquivalent(entry, liveEntry)) ?? null;
    return diffScanPosture(baseline, liveEntry);
  }, [findings, triageNotes, packageCount, scanHistory]);

  const waiverSummary = useMemo(
    () => findExpiringWaivers(findings, triageNotes, 14),
    [findings, triageNotes]
  );

  if (role === 'dev' || (findings.length === 0 && scanHistory.length === 0)) return null;
  const st = STATUS_STYLE[policy.status];
  const Icon = st.icon;
  const card = 'rounded-lg border border-border bg-card p-4 space-y-3';

  const updateField = <K extends keyof PolicyConfig>(key: K, value: PolicyConfig[K]) => {
    setPolicyError('');
    onUpdatePolicyConfig(parsePolicyConfig({ ...policyConfig, [key]: value }));
  };

  const handleImportPolicyFile = async (file: File | undefined) => {
    if (!file) return;
    setPolicyError('');
    if (file.size > MAX_POLICY_FILE_BYTES) {
      setPolicyError('Policy file exceeds 64 KB limit.');
      return;
    }
    try {
      const parsed = safeJsonParse(await file.text());
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        setPolicyError('Invalid policy JSON: expected an object.');
        return;
      }
      onUpdatePolicyConfig(parsePolicyConfig(parsed));
    } catch {
      setPolicyError('Could not parse policy JSON file.');
    }
  };

  return (
    <section aria-label="Persona insights" className="grid gap-4 md:grid-cols-2" data-testid="persona-insights">
      {role === 'po' && findings.length > 0 && (
        <div className={card}>
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold flex items-center gap-1.5">
              <Wrench className="h-4 w-4" /> Sprint Backlog Candidates
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {onOpenFixPlan && (
                <Button size="sm" variant="default" onClick={onOpenFixPlan}>
                  <Wrench className="h-3.5 w-3.5 mr-1" /> Open Full Fix Plan
                </Button>
              )}
              <Button
                size="sm"
                variant="outline"
                onClick={() => triggerDownload(buildTicketCsv(plan), 'vulnlens-tickets.csv', 'text/csv')}
              >
                <Download className="h-3.5 w-3.5 mr-1" /> Ticket CSV
              </Button>
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            {plan.length} package bump(s) resolve {new Set(plan.flatMap((p) => p.resolvesFindingIds)).size} finding(s).
          </p>
          <ul
            tabIndex={0}
            aria-label="Sprint backlog upgrade candidates"
            className="space-y-1.5 max-h-56 overflow-y-auto text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
          >
            {plan.slice(0, 12).map((s) => (
              <li key={`${s.ecosystem}-${s.packageName}-${s.currentVersion}`} className="flex justify-between gap-2 border-b border-border/50 pb-1">
                <span className="font-mono truncate">{s.packageName} {s.currentVersion} → {s.targetVersion}</span>
                <span className={cn('shrink-0', s.bump === 'major' && 'text-amber-700 dark:text-amber-400')}>
                  {s.bump} · fixes {s.resolvesCves.length}{s.hasKev ? ' · KEV' : ''}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {(role === 'seceng' || role === 'po' || role === 'architect' || role === 'manager') && findings.length > 0 && (
        <div className={card}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className={cn('text-sm font-semibold flex items-center gap-1.5', st.cls)}>
              <Icon className="h-4 w-4" /> {role === 'po' || role === 'manager' ? 'Release Go / No-Go' : 'Policy Gate'}: {st.label}
            </h3>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setEditorOpen((v) => !v)}
                aria-expanded={editorOpen}
              >
                <SlidersHorizontal className="h-3.5 w-3.5 mr-1" />
                {editorOpen ? 'Hide Gate' : 'Configure Gate'}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() =>
                  triggerDownload(
                    JSON.stringify(policyConfig, null, 2) + '\n',
                    '.vulnlens-policy.json',
                    'application/json;charset=utf-8'
                  )
                }
                title="Export .vulnlens-policy.json for CI"
              >
                <Download className="h-3.5 w-3.5" />
                <span className="sr-only">Export policy JSON</span>
              </Button>
            </div>
          </div>

          <p className="text-xs text-muted-foreground">
            {policy.policyName} · {policy.evaluatedFindings} evaluated · {policy.waivedFindings} waived ·{' '}
            {policy.expiredWaivers} expired waiver(s)
          </p>

          {editorOpen && (
            <div
              className="rounded-md border border-border bg-muted/30 p-3 space-y-3 text-xs"
              data-testid="policy-gate-editor"
            >
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
                <div className="space-y-1">
                  <label htmlFor="policy-name" className="text-[11px] text-muted-foreground">
                    Policy Name
                  </label>
                  <Input
                    id="policy-name"
                    value={policyConfig.name}
                    onChange={(e) => updateField('name', e.target.value)}
                    className="h-8 text-xs"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="policy-max-cvss" className="text-[11px] text-muted-foreground">
                    Max CVSS (0–10)
                  </label>
                  <Input
                    id="policy-max-cvss"
                    type="number"
                    min={0}
                    max={10}
                    step={0.5}
                    value={policyConfig.maxCvssThreshold}
                    onChange={(e) => updateField('maxCvssThreshold', Number.parseFloat(e.target.value) || 0)}
                    className="h-8 text-xs font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="policy-max-aivss" className="text-[11px] text-muted-foreground">
                    Max AIVSS (0–10, 0=off)
                  </label>
                  <Input
                    id="policy-max-aivss"
                    type="number"
                    min={0}
                    max={10}
                    step={0.5}
                    value={policyConfig.maxAivssThreshold ?? 0}
                    onChange={(e) => {
                      const val = Number.parseFloat(e.target.value);
                      updateField(
                        'maxAivssThreshold',
                        Number.isFinite(val) && val > 0 ? val : undefined
                      );
                    }}
                    className="h-8 text-xs font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="policy-min-epss" className="text-[11px] text-muted-foreground">
                    Min EPSS % (0–100)
                  </label>
                  <Input
                    id="policy-min-epss"
                    type="number"
                    min={0}
                    max={100}
                    step={5}
                    value={Math.round(policyConfig.minEpssForGate * 100)}
                    onChange={(e) =>
                      updateField('minEpssForGate', (Number.parseFloat(e.target.value) || 0) / 100)
                    }
                    className="h-8 text-xs font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-1.5">
                {POLICY_TOGGLES.map((t) => (
                  <label key={t.key} className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={Boolean(policyConfig[t.key])}
                      onChange={(e) => updateField(t.key, e.target.checked)}
                      className="rounded border-border"
                    />
                    <span>{t.label}</span>
                  </label>
                ))}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-border/60">
                <div className="flex items-center gap-1.5">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept="application/json,.json"
                    className="hidden"
                    aria-label="Import .vulnlens-policy.json"
                    onChange={(e) => {
                      void handleImportPolicyFile(e.target.files?.[0]);
                      e.target.value = '';
                    }}
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => fileInputRef.current?.click()}
                  >
                    <Upload className="h-3.5 w-3.5 mr-1" /> Import JSON
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setPolicyError('');
                      onUpdatePolicyConfig(DEFAULT_POLICY);
                    }}
                  >
                    <RotateCcw className="h-3.5 w-3.5 mr-1" /> Reset
                  </Button>
                </div>
                <span className="text-[11px] text-muted-foreground">Saved in IndexedDB</span>
              </div>

              {policyError && (
                <div className="text-[11px] text-red-600 dark:text-red-400" role="alert">
                  {policyError}
                </div>
              )}
            </div>
          )}

          <ul
            tabIndex={0}
            aria-label="Policy violations"
            className="space-y-1 max-h-40 overflow-y-auto text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
          >
            {policy.violations.slice(0, 10).map((v) => {
              const matchedFinding = findingById.get(v.findingId);
              return (
                <li key={`${v.rule}-${v.findingId}`}>
                  {onSelectFinding && matchedFinding ? (
                    <button
                      type="button"
                      onClick={() => onSelectFinding(matchedFinding)}
                      className="w-full text-left rounded px-1.5 py-1 hover:bg-muted/70 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <span className="font-mono font-medium text-foreground">{v.cveId}</span>{' '}
                      {v.packageName} — {v.reason}
                    </button>
                  ) : (
                    <span>
                      <span className="font-mono">{v.cveId}</span> {v.packageName} — {v.reason}
                    </span>
                  )}
                </li>
              );
            })}
            {policy.violations.length === 0 && <li>No policy violations.</li>}
          </ul>
        </div>
      )}

      {(role === 'manager' || role === 'po' || role === 'seceng') && (
        <div className={card} data-testid="posture-trend-panel">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold flex items-center gap-1.5">
              <History className="h-4 w-4" /> Posture Diff &amp; Scan History
            </h3>
            <span className="text-[11px] text-muted-foreground tabular-nums">
              {scanHistory.length} saved snapshot{scanHistory.length === 1 ? '' : 's'}
            </span>
          </div>

          {postureDiff.hasBaseline ? (
            <div className="grid grid-cols-3 gap-2 text-center text-xs" data-testid="posture-diff-badges">
              <div className="rounded border border-red-500/40 p-2">
                <div className="text-lg font-semibold tabular-nums">+{postureDiff.newFindings.length}</div>
                <div className="text-[11px] text-muted-foreground">New</div>
              </div>
              <div className="rounded border border-emerald-500/40 p-2">
                <div className="text-lg font-semibold tabular-nums">−{postureDiff.fixedFindings.length}</div>
                <div className="text-[11px] text-muted-foreground">Fixed</div>
              </div>
              <div className="rounded border border-border p-2">
                <div className="text-lg font-semibold tabular-nums">{postureDiff.persistentCount}</div>
                <div className="text-[11px] text-muted-foreground">Persistent</div>
              </div>
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">
              Baseline posture captured locally. Subsequent uploads or repository scans will automatically highlight newly introduced and resolved CVEs.
            </p>
          )}

          {(waiverSummary.expired.length > 0 || waiverSummary.expiringSoon.length > 0) && (
            <div className="rounded border border-amber-500/40 bg-amber-500/5 p-2.5 text-xs space-y-1">
              <div className="font-medium flex items-center gap-1.5 text-amber-800 dark:text-amber-300">
                <Clock className="h-3.5 w-3.5" />
                Waiver Governance: {waiverSummary.expired.length} expired · {waiverSummary.expiringSoon.length} expiring ≤14d
              </div>
              <ul className="space-y-0.5 text-[11px] text-muted-foreground">
                {[...waiverSummary.expired, ...waiverSummary.expiringSoon].slice(0, 3).map((w) => (
                  <li key={w.findingId}>
                    <span className="font-mono">{w.cveId}</span> ({w.packageName}) —{' '}
                    {w.daysRemaining < 0
                      ? `expired ${Math.abs(w.daysRemaining)}d ago`
                      : `expires in ${w.daysRemaining}d (${w.waiverExpiresAt})`}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {scanHistory.length > 0 && (
            <ul
              tabIndex={0}
              className="space-y-1 max-h-32 overflow-y-auto text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
              aria-label="Recent scan snapshots"
            >
              {scanHistory.slice(0, 5).map((entry) => (
                <li
                  key={entry.id}
                  className="flex items-center justify-between gap-2 border-b border-border/40 pb-1 last:border-b-0"
                >
                  <span className="truncate" title={entry.label}>
                    {entry.label} · {new Date(entry.recordedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                  </span>
                  <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
                    {entry.totalFindings} total ({entry.criticalCount} crit · {entry.kevCount} KEV)
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {role === 'seceng' && findings.length > 0 && (
        <div className={card}>
          <h3 className="text-sm font-semibold">
            Risk Quadrant ({agentic ? 'CVSS/AIVSS' : 'CVSS'} × EPSS/KEV)
          </h3>
          <div className="grid grid-cols-2 gap-2 text-center text-xs">
            <button
              type="button"
              onClick={() => onFilterBySeverity?.('BLOCKERS')}
              className="rounded border border-red-500/40 p-2 hover:bg-red-500/10 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <div className="text-xl font-semibold tabular-nums">{quadrant.urgent}</div>
              <div>Fix now</div>
            </button>
            <button
              type="button"
              onClick={() => onFilterBySeverity?.('HIGH')}
              className="rounded border border-amber-500/40 p-2 hover:bg-amber-500/10 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <div className="text-xl font-semibold tabular-nums">{quadrant.scheduled}</div>
              <div>Schedule</div>
            </button>
            <button
              type="button"
              onClick={() => onFilterBySeverity?.('MEDIUM')}
              className="rounded border border-blue-500/40 p-2 hover:bg-blue-500/10 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <div className="text-xl font-semibold tabular-nums">{quadrant.watch}</div>
              <div>Watch</div>
            </button>
            <button
              type="button"
              onClick={() => onFilterBySeverity?.('LOW')}
              className="rounded border border-border p-2 hover:bg-muted/60 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <div className="text-xl font-semibold tabular-nums">{quadrant.low}</div>
              <div>Backlog</div>
            </button>
          </div>
        </div>
      )}

      {role === 'architect' && findings.length > 0 && (
        <div className={card}>
          <h3 className="text-sm font-semibold">Estate Posture by Ecosystem</h3>
          <ul className="space-y-1 text-xs">
            {ecoCounts.map(([eco, n]) => (
              <li key={eco}>
                <button
                  type="button"
                  onClick={() => onFilterByEcosystem?.(eco)}
                  className="w-full flex items-center justify-between rounded px-2 py-1 hover:bg-muted/70 transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <span>{eco}</span>
                  <span className="font-mono tabular-nums text-muted-foreground">{n}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
