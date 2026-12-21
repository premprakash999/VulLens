import type { CorrelatedFinding } from '@/src/types/vulnlens';
import { sanitizeCsvCell } from '@/src/lib/exporters';
import { compareVersions } from '@/src/lib/semver';

export interface UpgradeStep {
  readonly ecosystem: string;
  readonly packageName: string;
  readonly currentVersion: string;
  readonly targetVersion: string;
  readonly bump: 'patch' | 'minor' | 'major' | 'unknown';
  readonly resolvesFindingIds: string[];
  readonly resolvesCves: string[];
  readonly maxCvss: number;
  readonly hasKev: boolean;
}

function bumpKind(cur: string, target: string): UpgradeStep['bump'] {
  const a = cur.split(/[.+-]/).map((n) => parseInt(n, 10));
  const b = target.split(/[.+-]/).map((n) => parseInt(n, 10));
  if ([a[0], b[0]].some((n) => Number.isNaN(n))) return 'unknown';
  if (a[0] !== b[0]) return 'major';
  if ((a[1] ?? 0) !== (b[1] ?? 0)) return 'minor';
  return 'patch';
}

/** Groups findings so a single package bump resolves the maximum number of CVEs. */
export function buildUpgradePlan(findings: CorrelatedFinding[]): UpgradeStep[] {
  type Mutable = { -readonly [K in keyof UpgradeStep]: UpgradeStep[K] } & { ids: string[]; cves: Set<string> };
  const groups = new Map<string, Mutable>();
  for (const f of findings) {
    if (!f.fixedVersion) continue;
    const current = f.manifestVersion || f.artifactVersion || f.vitVersion || '';
    const key = `${f.ecosystem}::${f.packageName}::${current}`;
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, {
        ecosystem: f.ecosystem,
        packageName: f.packageName,
        currentVersion: current,
        targetVersion: f.fixedVersion,
        bump: bumpKind(current, f.fixedVersion),
        resolvesFindingIds: [],
        resolvesCves: [],
        maxCvss: f.cvssScore,
        hasKev: !!f.kevEntry,
        ids: [f.id],
        cves: new Set([f.cveId]),
      });
    } else {
      // Highest fixed version satisfies every advisory for this package.
      if (compareVersions(f.fixedVersion, existing.targetVersion) > 0) {
        existing.targetVersion = f.fixedVersion;
        existing.bump = bumpKind(current, f.fixedVersion);
      }
      existing.maxCvss = Math.max(existing.maxCvss, f.cvssScore);
      existing.hasKev = existing.hasKev || !!f.kevEntry;
      existing.ids.push(f.id);
      existing.cves.add(f.cveId);
    }
  }
  return [...groups.values()]
    .map((g) => ({
      ecosystem: g.ecosystem,
      packageName: g.packageName,
      currentVersion: g.currentVersion,
      targetVersion: g.targetVersion,
      bump: g.bump,
      resolvesFindingIds: g.ids,
      resolvesCves: [...g.cves],
      maxCvss: g.maxCvss,
      hasKev: g.hasKev,
    }))
    .sort(
      (a, b) =>
        Number(b.hasKev) - Number(a.hasKev) ||
        b.resolvesCves.length - a.resolvesCves.length ||
        b.maxCvss - a.maxCvss
    );
}

/** Copy-paste patch commands per ecosystem. */
export function buildUpgradeCommands(steps: UpgradeStep[]): string {
  const lines: string[] = ['# VulnLens upgrade plan — review each bump (major = breaking risk)'];
  for (const s of steps) {
    const note = `# ${s.packageName} ${s.currentVersion} -> ${s.targetVersion} (${s.bump}) fixes ${s.resolvesCves.join(', ')}`;
    lines.push(note);
    switch (s.ecosystem) {
      case 'npm':
        lines.push(`npm install ${s.packageName}@${s.targetVersion}`);
        break;
      case 'PyPI':
        lines.push(`pip install "${s.packageName}>=${s.targetVersion}"`);
        break;
      case 'Go':
        lines.push(`go get ${s.packageName}@v${s.targetVersion.replace(/^v/, '')}`);
        break;
      case 'crates.io':
        lines.push(`cargo update -p ${s.packageName} --precise ${s.targetVersion}`);
        break;
      case 'NuGet':
        lines.push(`dotnet add package ${s.packageName} --version ${s.targetVersion}`);
        break;
      case 'RubyGems':
        lines.push(`bundle update ${s.packageName}`);
        break;
      case 'Packagist':
        lines.push(`composer require ${s.packageName}:^${s.targetVersion}`);
        break;
      case 'Maven':
        lines.push(`# set <version>${s.targetVersion}</version> for ${s.packageName} in pom.xml`);
        break;
      default:
        lines.push(`# manual upgrade required (${s.ecosystem})`);
    }
  }
  return lines.join('\n') + '\n';
}

/** Jira / Azure DevOps compatible CSV: one ticket per package upgrade. */
export function buildTicketCsv(steps: UpgradeStep[]): string {
  const header = ['Summary', 'Description', 'Priority', 'Labels'];
  const rows = steps.map((s) => [
    `Upgrade ${s.packageName} ${s.currentVersion} → ${s.targetVersion}`,
    `Resolves ${s.resolvesCves.join(', ')}. Bump: ${s.bump}. Max CVSS ${s.maxCvss.toFixed(1)}${s.hasKev ? ' (CISA KEV)' : ''}.`,
    s.hasKev || s.maxCvss >= 9 ? 'Highest' : s.maxCvss >= 7 ? 'High' : 'Medium',
    'vulnlens,security',
  ]);
  return [header, ...rows].map((r) => r.map(sanitizeCsvCell).join(',')).join('\n') + '\n';
}
