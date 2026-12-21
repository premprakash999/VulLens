import { Package } from 'lucide-react';
import {
  type AdvisorLookupRequest,
  LibraryVersionAdvisorPanel,
} from '@/src/components/workbench/LibraryVersionAdvisorPanel';
import type { CorrelatedFinding, NetworkMode, ParsedPackage } from '@/src/types/vulnlens';

interface LibraryAdvisorPageProps {
  readonly networkMode: NetworkMode;
  readonly packages: ParsedPackage[];
  readonly findings: CorrelatedFinding[];
  readonly initialLookup?: AdvisorLookupRequest | null;
  readonly onSearchGlobalCves: (query: string) => void;
}

export function LibraryAdvisorPage({
  networkMode,
  packages,
  findings,
  initialLookup,
  onSearchGlobalCves,
}: LibraryAdvisorPageProps) {
  return (
    <div className="space-y-5">
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <Package className="h-5 w-5 text-primary shrink-0" />
          <h1 className="text-2xl font-semibold tracking-[-0.025em] text-foreground">
            Library Version Advisor
          </h1>
        </div>
        <p className="text-[13px] text-muted-foreground">
          Check any Maven, npm, PyPI, Go, Rust, or NuGet library against live registries and OSV
          to pick a verified clean upgrade version before editing your build files.
        </p>
      </div>

      <LibraryVersionAdvisorPanel
        networkMode={networkMode}
        packages={packages}
        findings={findings}
        initialLookup={initialLookup}
        onSearchGlobalCves={onSearchGlobalCves}
      />
    </div>
  );
}
