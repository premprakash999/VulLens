import React, { useEffect, useMemo, useState } from 'react';
import { Check, CheckCircle2, Search, ShieldCheck, Terminal } from 'lucide-react';
import { Input } from '@/src/components/ui/input';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/src/components/ui/tabs';
import {
  CopyButton,
  ManifestUpgradeDiff,
  SideBySideCodeDiff,
} from '@/src/components/CodeDiffView';
import { OWASP_CATEGORIES, SECURE_CODING_RULES } from '@/src/rules';
import type { SecureCodingRule, SecureCodingLanguage } from '@/src/types/vulnlens';
import { cn } from '@/src/lib/utils';

interface OwaspComparatorViewProps {
  initialRuleId?: string | null;
}

export function OwaspComparatorView({ initialRuleId }: OwaspComparatorViewProps) {
  const [activeTab, setActiveTab] = useState<
    SecureCodingLanguage | 'owasp-map'
  >('java-spring');
  const [selectedRuleId, setSelectedRuleId] = useState<string>(SECURE_CODING_RULES[0]?.id || '');
  const [search, setSearch] = useState('');

  useEffect(() => {
    if (!initialRuleId) return;
    const found = SECURE_CODING_RULES.find((r) => r.id === initialRuleId);
    if (found) {
      setSearch('');
      setActiveTab(found.language);
      setSelectedRuleId(found.id);
    }
  }, [initialRuleId]);

  const rulesForTab = useMemo(() => {
    if (activeTab === 'owasp-map') return [];
    const q = search.trim().toLowerCase();
    return SECURE_CODING_RULES.filter((r) => {
      if (r.language !== activeTab) return false;
      if (!q) return true;
      return [
        r.title,
        r.cweId,
        r.owaspId,
        r.framework,
        r.relatedPackages.join(' '),
        r.relatedCves.join(' '),
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [activeTab, search]);

  const activeRule: SecureCodingRule | undefined = useMemo(() => {
    const exact = rulesForTab.find((r) => r.id === selectedRuleId);
    return exact || rulesForTab[0];
  }, [rulesForTab, selectedRuleId]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-foreground">
            Secure Code Fixes &amp; Defensive Verification
          </h1>
          <p className="text-xs text-muted-foreground mt-1">
            Side-by-side vulnerable vs. hardened code patterns, OWASP Top 10:2021 mappings, and
            benign Burp Repeater / staging checks to confirm every fix blocks the attack class.
          </p>
        </div>
        <span className="font-mono text-[11px] tabular-nums text-muted-foreground shrink-0">
          {SECURE_CODING_RULES.length} verified rules · 5 stacks
        </span>
      </div>

      <Tabs
        value={activeTab}
        onValueChange={(v) => {
          const next = v as typeof activeTab;
          setActiveTab(next);
          setSearch('');
          if (next !== 'owasp-map') {
            const first = SECURE_CODING_RULES.find((r) => r.language === next);
            if (first) setSelectedRuleId(first.id);
          }
        }}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="max-w-full overflow-x-auto">
            <TabsList>
              <TabsTrigger value="java-spring">Java / Spring</TabsTrigger>
              <TabsTrigger value="typescript-node">TypeScript / Node</TabsTrigger>
              <TabsTrigger value="python-api">Python API</TabsTrigger>
              <TabsTrigger value="dockerfile">Dockerfile</TabsTrigger>
              <TabsTrigger value="cloud-iac">Cloud / IaC</TabsTrigger>
              <TabsTrigger value="go">Go</TabsTrigger>
              <TabsTrigger value="rust">Rust</TabsTrigger>
              <TabsTrigger value="dotnet">.NET</TabsTrigger>
              <TabsTrigger value="github-actions">GitHub Actions</TabsTrigger>
              <TabsTrigger value="owasp-map">OWASP Top 10 Matrix</TabsTrigger>
            </TabsList>
          </div>

          {activeTab !== 'owasp-map' && (
            <div className="relative w-full sm:w-64">
              <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by CVE, CWE, package..."
                aria-label="Filter secure coding rules"
                className="pl-8"
              />
            </div>
          )}
        </div>

        {(['java-spring', 'typescript-node', 'python-api', 'dockerfile', 'cloud-iac', 'go', 'rust', 'dotnet', 'github-actions'] as const).map((langTab) => (
          <TabsContent key={langTab} value={langTab}>
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
              <div className="lg:col-span-4 rounded-lg border border-border bg-card divide-y divide-border overflow-hidden lg:max-h-[calc(100vh-14rem)] lg:overflow-y-auto">
                {rulesForTab.length === 0 ? (
                  <div className="p-6 text-xs text-muted-foreground text-center space-y-2">
                    <div>No rules match &ldquo;{search}&rdquo;.</div>
                    <button
                      type="button"
                      onClick={() => setSearch('')}
                      className="text-blue-700 dark:text-blue-400 font-medium hover:underline cursor-pointer"
                    >
                      Clear filter
                    </button>
                  </div>
                ) : (
                  rulesForTab.map((rule) => {
                    const isSelected = activeRule?.id === rule.id;
                    return (
                      <button
                        key={rule.id}
                        type="button"
                        onClick={() => setSelectedRuleId(rule.id)}
                        className={cn(
                          'w-full text-left px-4 py-3.5 transition-colors duration-150 cursor-pointer focus-visible:outline-none border-l-2',
                          isSelected
                            ? 'border-l-blue-600 dark:border-l-blue-400 bg-blue-50/80 dark:bg-blue-500/10 text-foreground'
                            : 'border-l-transparent hover:bg-muted/60 text-foreground/85'
                        )}
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="font-mono font-medium text-blue-700 dark:text-blue-400">
                            {rule.owaspId} · {rule.cweId}
                          </span>
                          <span
                            className={cn(
                              'font-semibold',
                              rule.severity === 'CRITICAL'
                                ? 'text-rose-600 dark:text-rose-400'
                                : rule.severity === 'HIGH'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-blue-600 dark:text-blue-400'
                            )}
                          >
                            {rule.severity}
                          </span>
                        </div>
                        <div className="text-xs font-medium text-foreground mt-1 leading-snug">
                          {rule.title}
                        </div>
                        <div className="font-mono text-[11px] text-muted-foreground mt-1 truncate">
                          {rule.relatedCves.join(' · ')}
                        </div>
                      </button>
                    );
                  })
                )}
              </div>

              <div className="lg:col-span-8 space-y-5">
                {activeRule && (
                  <>
                    <div className="rounded-lg border border-border bg-card p-5 space-y-3">
                      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                        <span className="font-mono text-blue-700 dark:text-blue-400 font-semibold">
                          {activeRule.owaspId}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-foreground">{activeRule.cweId}</span>
                        <span aria-hidden="true">·</span>
                        <span>{activeRule.framework}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono text-foreground/85">
                          {activeRule.relatedCves.join(', ')}
                        </span>
                      </div>
                      <h2 className="text-base font-semibold tracking-tight text-foreground">
                        {activeRule.title}
                      </h2>
                      <p className="text-xs text-muted-foreground leading-relaxed">
                        {activeRule.summary}
                      </p>
                      <div className="text-xs text-muted-foreground pt-2.5 border-t border-border/70">
                        <span className="text-foreground font-medium">Business &amp; Security Impact: </span>
                        {activeRule.impact}
                      </div>
                    </div>

                    <SideBySideCodeDiff
                      vulnerableCode={activeRule.vulnerableCode}
                      remediatedCode={activeRule.remediatedCode}
                      language={activeRule.language}
                    />

                    {activeRule.manifestUpgrade && (
                      <ManifestUpgradeDiff
                        filename={activeRule.manifestUpgrade.filename}
                        before={activeRule.manifestUpgrade.before}
                        after={activeRule.manifestUpgrade.after}
                        language={
                          activeRule.manifestUpgrade.filename.endsWith('.xml')
                            ? 'xml'
                            : activeRule.manifestUpgrade.filename.endsWith('.json')
                            ? 'json'
                            : activeRule.manifestUpgrade.filename.endsWith('.txt') ||
                              activeRule.manifestUpgrade.filename.endsWith('.mod')
                            ? 'text'
                            : 'dockerfile'
                        }
                      />
                    )}

                    {activeRule.securityVerification && (
                      <div className="rounded-lg border border-border bg-card overflow-hidden">
                        <div className="px-4 py-3 border-b border-border bg-muted/35 flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <ShieldCheck className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                            <h3 className="text-xs font-semibold text-foreground">
                              Defensive Verification Playbook
                            </h3>
                          </div>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            {activeRule.securityVerification.toolLabel}
                          </span>
                        </div>

                        <div className="p-4 space-y-4">
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                            <div className="space-y-1">
                              <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wide">
                                What Attackers Probe
                              </div>
                              <p className="text-foreground/90 leading-relaxed">
                                {activeRule.securityVerification.attackerVector}
                              </p>
                            </div>
                            <div className="space-y-1">
                              <div className="text-[11px] font-medium text-muted-foreground uppercase tracking-wide">
                                Defense-in-Depth Principle
                              </div>
                              <p className="text-foreground/90 leading-relaxed">
                                {activeRule.securityVerification.defensePrinciple}
                              </p>
                            </div>
                          </div>

                          <div className="rounded-md border border-border bg-muted/30 overflow-hidden">
                            <div className="px-3 py-2 border-b border-border/70 flex items-center justify-between gap-2">
                              <div className="flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
                                <Terminal className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
                                <span>Benign Staging Regression Test</span>
                              </div>
                              <CopyButton
                                text={activeRule.securityVerification.safeVerificationTest}
                                label="Copy Test"
                              />
                            </div>
                            <pre className="p-3 text-xs font-mono text-foreground overflow-x-auto leading-relaxed">
                              {activeRule.securityVerification.safeVerificationTest}
                            </pre>
                          </div>

                          <div className="rounded-md border border-emerald-200 dark:border-emerald-500/30 bg-emerald-50/70 dark:bg-emerald-950/20 px-3.5 py-2.5 flex items-start gap-2 text-xs">
                            <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                            <div>
                              <span className="font-semibold text-emerald-800 dark:text-emerald-300">
                                Expected Hardened Result:{' '}
                              </span>
                              <span className="text-emerald-900/90 dark:text-emerald-100/90 leading-relaxed">
                                {activeRule.securityVerification.expectedHardenedResult}
                              </span>
                            </div>
                          </div>

                          <p className="text-[11px] text-muted-foreground">
                            Run verification requests strictly against your own local or authorized
                            staging environment to confirm your fix rejects the attack vector.
                          </p>
                        </div>
                      </div>
                    )}

                    <div className="rounded-lg border border-border bg-card p-4 space-y-2.5">
                      <h3 className="text-xs font-semibold text-foreground">
                        Remediation Verification Checklist
                      </h3>
                      <ul className="space-y-2">
                        {activeRule.remediationChecklist.map((step, i) => (
                          <li
                            key={i}
                            className="flex items-start gap-2.5 text-xs text-muted-foreground"
                          >
                            <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                            <span>{step}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </>
                )}
              </div>
            </div>
          </TabsContent>
        ))}

        <TabsContent value="owasp-map">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {OWASP_CATEGORIES.map((cat) => (
              <div
                key={cat.id}
                className="rounded-lg border border-border bg-card p-5 space-y-3"
              >
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-semibold text-foreground">{cat.name}</h3>
                  <span className="font-mono text-[11px] text-muted-foreground tabular-nums shrink-0">
                    {cat.cwes.length} CWEs
                  </span>
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed">{cat.description}</p>
                {cat.asvsChapter && (
                  <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400">
                    {cat.asvsChapter}
                  </div>
                )}
                <div className="font-mono text-[11px] text-blue-700 dark:text-blue-400 leading-relaxed">
                  {cat.cwes.join(' · ')}
                </div>
                <ul className="space-y-1.5 pt-2 border-t border-border">
                  {cat.verificationChecklist.map((item, idx) => (
                    <li
                      key={idx}
                      className="text-xs text-muted-foreground flex items-start gap-2"
                    >
                      <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
