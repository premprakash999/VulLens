import { ChevronDown, ChevronRight, Download, FileText, FolderOpen, ShieldAlert } from 'lucide-react';
import { useMemo, useState } from 'react';
import { CopyButton } from '@/src/components/CodeDiffView';
import { Button } from '@/src/components/ui/button';
import { BumpBadge, FixActionBlock, ShellToggle, useFixShell } from '@/src/components/workbench/FixSuggestion';
import { triggerDownload } from '@/src/lib/exporters';
import { isWaived } from '@/src/lib/policy-engine';
import {
  buildFixPlanMarkdown,
  buildUnfixableList,
  buildUpgradeCommands,
  buildUpgradePlan,
  renderCommand,
  type UpgradeStep,
} from '@/src/lib/upgrade-planner';
import type { CorrelatedFinding, ParsedPackage, TriageNote } from '@/src/types/vulnlens';

interface FixPlanPanelProps {
  readonly findings: CorrelatedFinding[];
  readonly packages: ParsedPackage[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly onSelectDetail: (finding: CorrelatedFinding) => void;
}

const stepKey = (s: UpgradeStep) => `${s.ecosystem}::${s.packageName}::${s.folder}`;

/**
 * Repo-wide fix plan: the fewest upgrades that fix the most findings, grouped by project folder,
 * with copy / download of the selected changes. Dismissed findings are left out.
 */
export function FixPlanPanel({ findings, packages, triageNotes, onSelectDetail }: FixPlanPanelProps) {
  const steps = useMemo(() => buildUpgradePlan(findings, { packages, triageNotes }), [findings, packages, triageNotes]);
  const unfixable = useMemo(() => buildUnfixableList(findings, { triageNotes }), [findings, triageNotes]);
  const findingById = useMemo(() => new Map(findings.map((f) => [f.id, f])), [findings]);

  // Keys the user un-ticked; everything else is selected (new steps start selected).
  const [deselected, setDeselected] = useState<Set<string>>(() => new Set());
  const [shell, setShell] = useFixShell();
  const [withTests, setWithTests] = useState(false);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());

  const selected = steps.filter((s) => !deselected.has(stepKey(s)));
  const fixedCount = new Set(steps.flatMap((s) => s.resolvesFindingIds)).size;
  const majorCount = steps.filter((s) => s.bump === 'major').length;
  const dismissedCount = useMemo(() => {
    const today = new Date().toISOString().slice(0, 10);
    return findings.filter((f) => isWaived(triageNotes[f.id], today) === 'VALID').length;
  }, [findings, triageNotes]);

  const folders = useMemo(() => {
    const map = new Map<string, UpgradeStep[]>();
    for (const s of steps) map.set(s.folder, [...(map.get(s.folder) ?? []), s]);
    return [...map.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [steps]);

  const toggle = (set: Set<string>, key: string) => {
    const next = new Set(set);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    return next;
  };

  if (findings.length === 0) {
    return (
      <section
        className="rounded-lg border border-border bg-card p-6 text-center text-sm text-muted-foreground"
        data-testid="fix-plan"
      >
        Scan a project first: the fix plan lists the upgrades that fix its findings.
      </section>
    );
  }

  return (
    <section className="rounded-lg border border-border bg-card" aria-label="Fix plan" data-testid="fix-plan">
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-border p-4">
        <div className="space-y-1">
          <h2 className="text-sm font-semibold text-foreground">Fix plan</h2>
          <p className="text-xs text-muted-foreground">
            <span className="font-medium text-foreground">{steps.length}</span> upgrade{steps.length === 1 ? '' : 's'}{' '}
            fix <span className="font-medium text-foreground">{fixedCount}</span> finding{fixedCount === 1 ? '' : 's'}
            {majorCount > 0 && <> · {majorCount} major (test before merging)</>}
            {unfixable.length > 0 && (
              <>
                {' '}
                · {unfixable.length} package{unfixable.length === 1 ? '' : 's'} with no fix yet
              </>
            )}
            {dismissedCount > 0 && (
              <>
                {' '}
                · {dismissedCount} dismissed finding
                {dismissedCount === 1 ? '' : 's'} left out
              </>
            )}
          </p>
          <p className="text-[11px] text-muted-foreground">
            Most urgent first: actively exploited, then the upgrades that fix the most. Suggestions only; nothing runs
            automatically.
          </p>
        </div>
        {steps.length > 0 && (
          <div className="flex flex-col items-end gap-2">
            <div className="flex flex-wrap items-center justify-end gap-2">
              <ShellToggle shell={shell} onChange={setShell} />
              <label className="flex items-center gap-1.5 text-[11px] text-muted-foreground cursor-pointer">
                <input
                  type="checkbox"
                  className="h-3.5 w-3.5 cursor-pointer"
                  checked={withTests}
                  onChange={(e) => setWithTests(e.target.checked)}
                />
                Run tests after each upgrade, roll back failures
              </label>
            </div>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <CopyButton
                text={buildUpgradeCommands(selected, { shell, withTests })}
                label={`Copy selected (${selected.length})`}
              />
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 px-2.5 text-[11px]"
                onClick={() =>
                  shell === 'powershell'
                    ? triggerDownload(
                        buildUpgradeCommands(selected, { shell, withTests }),
                        'vulnlens-fix-plan.ps1',
                        'text/plain'
                      )
                    : triggerDownload(
                        buildUpgradeCommands(selected, { shell, withTests }),
                        'vulnlens-fix-plan.sh',
                        'text/x-shellscript'
                      )
                }
              >
                <Download className="h-3 w-3" /> Script ({shell === 'powershell' ? '.ps1' : '.sh'})
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 px-2.5 text-[11px]"
                onClick={() =>
                  triggerDownload(buildFixPlanMarkdown(selected, unfixable), 'vulnlens-fix-plan.md', 'text/markdown')
                }
              >
                <FileText className="h-3 w-3" /> Markdown
              </Button>
            </div>
          </div>
        )}
      </header>

      {steps.length === 0 && (
        <p className="p-4 text-xs text-muted-foreground">No upgrades available for the current findings.</p>
      )}

      <div className="divide-y divide-border">
        {folders.map(([folder, folderSteps]) => (
          <div key={folder || '.'} className="p-4 space-y-2">
            <h3 className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
              <FolderOpen className="h-3.5 w-3.5 text-muted-foreground" />
              <span className="font-mono">{folder ? `${folder}/` : 'Project root'}</span>
              <span className="font-normal text-muted-foreground">({folderSteps.length})</span>
            </h3>
            <ul className="space-y-1.5">
              {folderSteps.map((s) => {
                const key = stepKey(s);
                const isOpen = expanded.has(key);
                const firstCommand = s.actions.find((a) => a.kind !== 'manual');
                return (
                  <li key={key} className="rounded-md border border-border" data-testid="fix-plan-step">
                    <div className="flex flex-wrap items-center gap-2 px-3 py-2">
                      <input
                        type="checkbox"
                        className="h-3.5 w-3.5 accent-current cursor-pointer"
                        checked={!deselected.has(key)}
                        onChange={() => setDeselected((d) => toggle(d, key))}
                        aria-label={`Include ${s.packageName} in the copied plan`}
                      />
                      <button
                        type="button"
                        className="flex items-center gap-1 text-left cursor-pointer"
                        onClick={() => setExpanded((e) => toggle(e, key))}
                        aria-expanded={isOpen}
                      >
                        {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        <span className="font-mono text-xs font-medium text-foreground">{s.packageName}</span>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {s.currentVersion || '?'} →{' '}
                          <span className="text-emerald-700 dark:text-emerald-400">{s.targetVersion}</span>
                        </span>
                      </button>
                      <BumpBadge bump={s.bump} />
                      {s.hasKev && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-red-300 bg-red-50 px-2 py-0.5 text-[10px] font-medium text-red-800 dark:border-red-500/40 dark:bg-red-950/30 dark:text-red-300">
                          <ShieldAlert className="h-3 w-3" /> actively exploited
                        </span>
                      )}
                      {s.dependency === 'transitive' && (
                        <span className="rounded-full border border-border px-2 py-0.5 text-[10px] text-muted-foreground">
                          indirect
                        </span>
                      )}
                      <span className="ml-auto text-[11px] text-muted-foreground tabular-nums">
                        fixes {s.resolvesCves.length} CVE
                        {s.resolvesCves.length === 1 ? '' : 's'} · max CVSS {s.maxCvss.toFixed(1)}
                      </span>
                    </div>
                    {!isOpen && firstCommand && (
                      <div className="px-3 pb-2 -mt-1">
                        <code className="block truncate text-[11px] font-mono text-muted-foreground">
                          {firstCommand.kind === 'edit'
                            ? `edit ${firstCommand.file ?? 'manifest'} → ${firstCommand.text.includes('<version>') ? `<version>${s.targetVersion}</version>` : firstCommand.text.split('\n')[0]}`
                            : renderCommand(firstCommand, shell)}
                        </code>
                      </div>
                    )}
                    {isOpen && (
                      <div className="space-y-2.5 border-t border-border px-3 py-3">
                        {s.actions.map((action, i) => (
                          <FixActionBlock key={i} action={action} shell={shell} />
                        ))}
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {s.resolvesFindingIds.map((id) => {
                            const f = findingById.get(id);
                            if (!f) return null;
                            return (
                              <button
                                key={id}
                                type="button"
                                onClick={() => onSelectDetail(f)}
                                className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-blue-700 hover:bg-muted dark:text-blue-400 cursor-pointer"
                              >
                                {f.cveId}
                              </button>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        ))}

        {unfixable.length > 0 && (
          <div className="p-4 space-y-2">
            <h3 className="text-xs font-semibold text-foreground">No fixed version yet</h3>
            <p className="text-[11px] text-muted-foreground">
              No upgrade fixes these yet. Watch the advisories, and consider mitigations or replacing the package.
            </p>
            <ul className="space-y-1">
              {unfixable.map((u) => (
                <li key={`${u.ecosystem}::${u.packageName}`} className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="font-mono font-medium text-foreground">{u.packageName}</span>
                  <span className="font-mono text-muted-foreground">{u.currentVersion || '?'}</span>
                  {u.hasKev && (
                    <span className="text-[10px] font-medium text-red-700 dark:text-red-400">actively exploited</span>
                  )}
                  <span className="text-muted-foreground">{u.cves.join(', ')}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  );
}
