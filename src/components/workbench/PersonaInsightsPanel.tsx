import { useMemo } from 'react';
import { Download, ShieldCheck, ShieldAlert, ShieldX, Wrench } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { triggerDownload } from '@/src/lib/exporters';
import { evaluatePolicy } from '@/src/lib/policy-engine';
import {
  buildTicketCsv,
  buildUpgradeCommands,
  buildUpgradePlan,
} from '@/src/lib/upgrade-planner';
import { cn } from '@/src/lib/utils';
import type { CorrelatedFinding, TriageNote, UserRole } from '@/src/types/vulnlens';

interface Props {
  readonly role: UserRole;
  readonly findings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
}

const STATUS_STYLE = {
  PASS: { icon: ShieldCheck, cls: 'text-emerald-700 dark:text-emerald-400', label: 'GO' },
  WARN: { icon: ShieldAlert, cls: 'text-amber-700 dark:text-amber-400', label: 'GO (with warnings)' },
  FAIL: { icon: ShieldX, cls: 'text-red-700 dark:text-red-400', label: 'NO-GO' },
} as const;

/** Persona-native decision panels (Dev upgrade planner, SecEng gate/quadrant, Architect posture, PO go/no-go). */
export function PersonaInsightsPanel({ role, findings, triageNotes }: Props) {
  const plan = useMemo(() => buildUpgradePlan(findings), [findings]);
  const policy = useMemo(() => evaluatePolicy(findings, triageNotes), [findings, triageNotes]);
  const quadrant = useMemo(() => {
    const q = { urgent: 0, scheduled: 0, watch: 0, low: 0 };
    for (const f of findings) {
      const highCvss = f.cvssScore >= 7;
      const highEpss = (f.epssScore ?? 0) >= 0.1 || !!f.kevEntry;
      if (highCvss && highEpss) q.urgent++;
      else if (highCvss) q.scheduled++;
      else if (highEpss) q.watch++;
      else q.low++;
    }
    return q;
  }, [findings]);
  const ecoCounts = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of findings) m.set(f.ecosystem, (m.get(f.ecosystem) || 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [findings]);

  if (role === 'manager' || findings.length === 0) return null;
  const st = STATUS_STYLE[policy.status];
  const Icon = st.icon;

  const card = 'rounded-lg border border-border bg-card p-4 space-y-3';

  return (
    <section aria-label="Persona insights" className="grid gap-4 md:grid-cols-2" data-testid="persona-insights">
      {(role === 'dev' || role === 'po') && (
        <div className={card}>
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold flex items-center gap-1.5">
              <Wrench className="h-4 w-4" /> {role === 'dev' ? 'Upgrade Planner' : 'Sprint Backlog Candidates'}
            </h3>
            <div className="flex gap-2">
              {role === 'dev' && (
                <Button size="sm" variant="outline" onClick={() => triggerDownload(buildUpgradeCommands(plan), 'vulnlens-upgrade.sh', 'text/x-shellscript')}>
                  <Download className="h-3.5 w-3.5 mr-1" /> Commands
                </Button>
              )}
              <Button size="sm" variant="outline" onClick={() => triggerDownload(buildTicketCsv(plan), 'vulnlens-tickets.csv', 'text/csv')}>
                <Download className="h-3.5 w-3.5 mr-1" /> Ticket CSV
              </Button>
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            {plan.length} package bump(s) resolve {new Set(plan.flatMap((p) => p.resolvesFindingIds)).size} finding(s).
          </p>
          <ul className="space-y-1.5 max-h-56 overflow-y-auto text-xs">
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

      {(role === 'seceng' || role === 'po' || role === 'architect') && (
        <div className={card}>
          <h3 className={cn('text-sm font-semibold flex items-center gap-1.5', st.cls)}>
            <Icon className="h-4 w-4" /> {role === 'po' ? 'Release Go / No-Go' : 'Policy Gate'}: {st.label}
          </h3>
          <p className="text-xs text-muted-foreground">
            {policy.policyName} · {policy.evaluatedFindings} evaluated · {policy.waivedFindings} waived ·{' '}
            {policy.expiredWaivers} expired waiver(s)
          </p>
          <ul className="space-y-1 max-h-40 overflow-y-auto text-xs">
            {policy.violations.slice(0, 10).map((v) => (
              <li key={`${v.rule}-${v.findingId}`}>
                <span className="font-mono">{v.cveId}</span> {v.packageName} — {v.reason}
              </li>
            ))}
            {policy.violations.length === 0 && <li>No policy violations.</li>}
          </ul>
        </div>
      )}

      {role === 'seceng' && (
        <div className={card}>
          <h3 className="text-sm font-semibold">Risk Quadrant (CVSS × EPSS/KEV)</h3>
          <div className="grid grid-cols-2 gap-2 text-center text-xs">
            <div className="rounded border border-red-500/40 p-2"><div className="text-xl font-semibold">{quadrant.urgent}</div>Fix now</div>
            <div className="rounded border border-amber-500/40 p-2"><div className="text-xl font-semibold">{quadrant.scheduled}</div>Schedule</div>
            <div className="rounded border border-blue-500/40 p-2"><div className="text-xl font-semibold">{quadrant.watch}</div>Watch</div>
            <div className="rounded border border-border p-2"><div className="text-xl font-semibold">{quadrant.low}</div>Backlog</div>
          </div>
        </div>
      )}

      {role === 'architect' && (
        <div className={card}>
          <h3 className="text-sm font-semibold">Estate Posture by Ecosystem</h3>
          <ul className="space-y-1 text-xs">
            {ecoCounts.map(([eco, n]) => (
              <li key={eco} className="flex justify-between"><span>{eco}</span><span className="tabular-nums">{n}</span></li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
