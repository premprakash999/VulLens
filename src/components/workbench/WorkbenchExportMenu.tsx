import {
  ChevronDown,
  Download,
  FileCode2,
  FileDown,
  FileJson,
  FileSpreadsheet,
  FileText,
  Loader2,
  Package,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Button } from '@/src/components/ui/button';
import { buildBaselineDocument } from '@/src/lib/baseline';
import {
  exportActionPlanToMarkdown,
  exportCycloneDxSbomVex,
  exportFindingsToCsv,
  exportFindingsToSarif,
  triggerDownload,
} from '@/src/lib/exporters';
import { buildOpenVexDocument } from '@/src/lib/vex-governance';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  ParsedPackage,
  TriageNote,
  UserRole,
} from '@/src/types/vulnlens';

interface WorkbenchExportMenuProps {
  readonly userRole: UserRole;
  readonly findings: CorrelatedFinding[];
  readonly filteredFindings: CorrelatedFinding[];
  readonly packages: ParsedPackage[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly agenticProfile?: AgenticProfileSetting | null;
  readonly isExportingPdf: boolean;
  readonly onExportExecutivePdf: () => Promise<void>;
  readonly onExportExecutiveJson: () => void;
}

export function WorkbenchExportMenu({
  userRole,
  findings,
  filteredFindings,
  packages,
  triageNotes,
  agenticProfile,
  isExportingPdf,
  onExportExecutivePdf,
  onExportExecutiveJson,
}: WorkbenchExportMenuProps) {
  const [exportMenuOpen, setExportMenuOpen] = useState(false);
  const exportMenuRef = useRef<HTMLDivElement | null>(null);

  const primaryExport: 'action-plan' | 'sarif' | 'executive-pdf' =
    userRole === 'dev' ? 'action-plan' : userRole === 'seceng' ? 'sarif' : 'executive-pdf';

  useEffect(() => {
    if (!exportMenuOpen) return;
    const handleOutside = (e: MouseEvent) => {
      if (exportMenuRef.current && !exportMenuRef.current.contains(e.target as Node)) {
        setExportMenuOpen(false);
      }
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportMenuOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [exportMenuOpen]);

  return (
    <>
      {primaryExport === 'action-plan' && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={findings.length === 0}
          onClick={() => exportActionPlanToMarkdown(filteredFindings, triageNotes, agenticProfile)}
          title="Download Remediation Action Plan (.md)"
        >
          <FileText className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
          <span>Action Plan (.md)</span>
        </Button>
      )}
      {primaryExport === 'sarif' && (
        <Button
          type="button"
          variant={findings.length > 0 ? 'default' : 'outline'}
          size="sm"
          disabled={findings.length === 0}
          onClick={() => exportFindingsToSarif(filteredFindings, triageNotes, agenticProfile)}
          title="Download GitHub / ADO SARIF 2.1.0 (.sarif)"
        >
          <FileCode2 className="h-3.5 w-3.5" />
          <span>SARIF 2.1.0</span>
        </Button>
      )}
      {primaryExport === 'executive-pdf' && (
        <Button
          type="button"
          variant={findings.length > 0 ? 'default' : 'outline'}
          size="sm"
          disabled={isExportingPdf}
          onClick={() => void onExportExecutivePdf()}
          title="Download comprehensive Executive Security Report (.pdf)"
        >
          {isExportingPdf ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <FileDown className="h-3.5 w-3.5" />
          )}
          <span>{isExportingPdf ? 'Generating PDF...' : 'Executive PDF'}</span>
        </Button>
      )}

      <div className="relative" ref={exportMenuRef}>
        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-haspopup="menu"
          aria-expanded={exportMenuOpen}
          onClick={() => setExportMenuOpen((prev) => !prev)}
        >
          <Download className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
          <span>Export</span>
          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
        </Button>

        {exportMenuOpen && (
          <div
            role="menu"
            aria-label="Export security reports and artifacts"
            className="absolute left-0 sm:left-auto sm:right-0 mt-1.5 w-72 max-w-[calc(100vw-2rem)] rounded-lg border border-border bg-card shadow-lg py-1.5 z-50"
          >
            <div className="px-3 py-1 text-[11px] font-medium text-muted-foreground">
              Executive &amp; Leadership Reports
            </div>
            {primaryExport !== 'executive-pdf' && (
              <button
                type="button"
                role="menuitem"
                disabled={isExportingPdf}
                onClick={() => {
                  setExportMenuOpen(false);
                  void onExportExecutivePdf();
                }}
                className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
              >
                <FileDown className="h-3.5 w-3.5 mt-0.5 text-blue-600 dark:text-blue-400 shrink-0" />
                <div>
                  <div className="font-medium text-foreground">Executive Report (.pdf)</div>
                  <div className="text-[11px] text-muted-foreground">
                    Posture grade, team SLA rollup, OWASP &amp; radar
                  </div>
                </div>
              </button>
            )}
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setExportMenuOpen(false);
                onExportExecutiveJson();
              }}
              className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer"
            >
              <FileJson className="h-3.5 w-3.5 mt-0.5 text-blue-600 dark:text-blue-400 shrink-0" />
              <div>
                <div className="font-medium text-foreground">Executive Intelligence (.json)</div>
                <div className="text-[11px] text-muted-foreground">
                  Structured KPIs, team backlog &amp; audit proof
                </div>
              </div>
            </button>

            <div className="my-1 border-t border-border" />
            <div className="px-3 py-1 text-[11px] font-medium text-muted-foreground">
              CI/CD, JFrog &amp; Compliance Standards
            </div>
            {primaryExport !== 'sarif' && (
              <button
                type="button"
                role="menuitem"
                disabled={findings.length === 0}
                onClick={() => {
                  setExportMenuOpen(false);
                  exportFindingsToSarif(filteredFindings, triageNotes, agenticProfile);
                }}
                className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
              >
                <FileCode2 className="h-3.5 w-3.5 mt-0.5 text-violet-600 dark:text-violet-400 shrink-0" />
                <div>
                  <div className="font-medium text-foreground">
                    GitHub / ADO SARIF 2.1.0 (.sarif)
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    Direct upload to GitHub Code Scanning &amp; ADO
                  </div>
                </div>
              </button>
            )}
            <button
              type="button"
              role="menuitem"
              disabled={packages.length === 0 && findings.length === 0}
              onClick={() => {
                setExportMenuOpen(false);
                exportCycloneDxSbomVex(packages, filteredFindings, triageNotes, agenticProfile);
              }}
              className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <Package className="h-3.5 w-3.5 mt-0.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <div>
                <div className="font-medium text-foreground">
                  CycloneDX 1.6 AI-BOM + VEX (.cdx.json)
                </div>
                <div className="text-[11px] text-muted-foreground">
                  JFrog Xray &amp; OWASP Dependency-Track format
                </div>
              </div>
            </button>
            <button
              type="button"
              role="menuitem"
              disabled={findings.length === 0}
              onClick={() => {
                setExportMenuOpen(false);
                triggerDownload(
                  JSON.stringify(buildOpenVexDocument(findings, triageNotes), null, 2) + '\n',
                  '.vulnlens-vex.json',
                  'application/json;charset=utf-8'
                );
              }}
              className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <FileJson className="h-3.5 w-3.5 mt-0.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <div>
                <div className="font-medium text-foreground">
                  OpenVEX Waivers (.vulnlens-vex.json)
                </div>
                <div className="text-[11px] text-muted-foreground">
                  Git-reviewable team waivers &amp; not-affected statements
                </div>
              </div>
            </button>
            <button
              type="button"
              role="menuitem"
              disabled={findings.length === 0}
              onClick={() => {
                setExportMenuOpen(false);
                triggerDownload(
                  JSON.stringify(buildBaselineDocument(findings), null, 2) + '\n',
                  '.vulnlens-baseline.json',
                  'application/json;charset=utf-8'
                );
              }}
              className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <FileCode2 className="h-3.5 w-3.5 mt-0.5 text-blue-600 dark:text-blue-400 shrink-0" />
              <div>
                <div className="font-medium text-foreground">
                  PR Delta Baseline (.vulnlens-baseline.json)
                </div>
                <div className="text-[11px] text-muted-foreground">
                  Fail CI only on newly introduced vulnerabilities
                </div>
              </div>
            </button>

            <div className="my-1 border-t border-border" />
            <div className="px-3 py-1 text-[11px] font-medium text-muted-foreground">
              Engineering &amp; Spreadsheet Exports
            </div>
            {primaryExport !== 'action-plan' && (
              <button
                type="button"
                role="menuitem"
                disabled={findings.length === 0}
                onClick={() => {
                  setExportMenuOpen(false);
                  exportActionPlanToMarkdown(filteredFindings, triageNotes, agenticProfile);
                }}
                className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
              >
                <FileText className="h-3.5 w-3.5 mt-0.5 text-muted-foreground shrink-0" />
                <div>
                  <div className="font-medium text-foreground">Remediation Action Plan (.md)</div>
                  <div className="text-[11px] text-muted-foreground">
                    Copy-ready Jira / PR checklist with code diffs
                  </div>
                </div>
              </button>
            )}
            <button
              type="button"
              role="menuitem"
              disabled={findings.length === 0}
              onClick={() => {
                setExportMenuOpen(false);
                exportFindingsToCsv(filteredFindings, triageNotes, agenticProfile);
              }}
              className="w-full px-3 py-2 text-left text-xs hover:bg-muted/60 flex items-start gap-2.5 cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <FileSpreadsheet className="h-3.5 w-3.5 mt-0.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <div>
                <div className="font-medium text-foreground">Repo Findings Table (.csv)</div>
                <div className="text-[11px] text-muted-foreground">
                  Formula-safe spreadsheet ({filteredFindings.length} rows)
                </div>
              </div>
            </button>
          </div>
        )}
      </div>
    </>
  );
}
