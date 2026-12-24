import { escapeMarkdownCell, sanitizeCsvCell } from '@/src/lib/exporters';
import { isWaived } from '@/src/lib/policy-engine';
import { compareVersions } from '@/src/lib/semver';
import type {
  CorrelatedFinding,
  Ecosystem,
  ParsedPackage,
  SourceFileType,
  TriageNote,
} from '@/src/types/vulnlens';

/** Whether the vulnerable package is listed in the project's own manifest or pulled in by another. */
export type DependencyKind = 'direct' | 'transitive' | 'unknown';

export type PackageManager =
  | 'npm'
  | 'yarn'
  | 'pnpm'
  | 'bun'
  | 'maven'
  | 'gradle'
  | 'pip'
  | 'poetry'
  | 'uv'
  | 'go'
  | 'cargo'
  | 'dotnet'
  | 'bundler'
  | 'composer'
  | 'docker'
  | 'github-actions'
  | 'generic';

/**
 * One thing to do to apply a fix:
 * - `command`: a shell command to run (built only from validated tokens),
 * - `edit`: a snippet to put in `file`,
 * - `manual`: an instruction for the reader.
 */
export interface FixAction {
  readonly kind: 'command' | 'edit' | 'manual';
  /** Display text. For commands: the Bash form (see `renderCommand` for other shells). */
  readonly text: string;
  readonly file?: string;
  /** For commands: the program and its arguments, each validated, so any shell can quote them. */
  readonly argv?: readonly string[];
  /** The same change as the action before it, done by hand instead (e.g. editing pom.xml). */
  readonly alternative?: boolean;
}

/** Shells VulnLens writes commands for. Bash also covers zsh and Git Bash. */
export type Shell = 'bash' | 'powershell';

/**
 * Upgrade, run the tests, and put the old version back if either fails. Only offered when a
 * command can set an exact version directly (so the old version can be restored the same way).
 */
export interface SafeUpgrade {
  readonly upgrade: readonly (readonly string[])[];
  readonly test: readonly string[];
  readonly revert: readonly (readonly string[])[];
  /** Something still to do by hand once the tests pass (e.g. update requirements.txt). */
  readonly note?: string;
}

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
  /** Folder of the manifest the package came from ('' = project root or unknown). */
  readonly folder: string;
  readonly sourceFile?: string;
  readonly packageManager: PackageManager;
  readonly dependency: DependencyKind;
  readonly scope: 'runtime' | 'dev';
  readonly actions: FixAction[];
  /** Upgrade + test + automatic rollback, when the old version can be restored by command. */
  readonly safeUpgrade?: SafeUpgrade;
  /** False when the package name or version failed validation: only a manual instruction is given. */
  readonly safe: boolean;
}

/** Vulnerable packages with no published fixed version yet. */
export interface UnfixableItem {
  readonly ecosystem: string;
  readonly packageName: string;
  readonly currentVersion: string;
  readonly findingIds: string[];
  readonly cves: string[];
  readonly maxCvss: number;
  readonly hasKev: boolean;
}

export interface UpgradePlanOptions {
  /** Parsed inventory: used to find each package's manifest, folder and package manager. */
  readonly packages?: readonly ParsedPackage[];
  /** Triage notes: findings with a valid waiver / false positive / mitigation are left out. */
  readonly triageNotes?: Record<string, TriageNote>;
  /** Keep dismissed findings (e.g. to show the fix for one finding in its detail panel). */
  readonly includeWaived?: boolean;
  /** YYYY-MM-DD, for waiver expiry. Defaults to today. */
  readonly today?: string;
}

// ---------------------------------------------------------------------------------------------
// Validation: nothing taken from an uploaded file reaches a command unless it passes these rules.
// ---------------------------------------------------------------------------------------------

const SAFE_VERSION = /^v?[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;

const SAFE_NAME: Partial<Record<Ecosystem, RegExp>> = {
  npm: /^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]{0,213}$/i,
  Maven: /^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*$/,
  PyPI: /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,200}[A-Za-z0-9])?$/,
  Go: /^[A-Za-z0-9][A-Za-z0-9._~/-]{0,250}$/,
  'crates.io': /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/,
  NuGet: /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/,
  RubyGems: /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/,
  Packagist: /^[a-z0-9][a-z0-9_.-]*\/[a-z0-9][a-z0-9_.-]*$/i,
  Docker: /^[a-z0-9][a-z0-9._:/-]{0,200}$/i,
  'GitHub Actions': /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+$/,
};

/** A full container image reference used as a Docker "fixed version", e.g. `eclipse-temurin:21-jre-alpine`. */
const SAFE_IMAGE_REF = /^[a-z0-9][a-z0-9._/-]{0,200}:[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/;
const SAFE_PROPERTY = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$/;
/** Folders that can be used in `cd "<folder>"` without any shell interpretation. */
const SAFE_FOLDER = /^[A-Za-z0-9_@+][A-Za-z0-9_.@+ /-]{0,250}$/;

export function isSafePackageName(ecosystem: string, name: string): boolean {
  const rule = SAFE_NAME[ecosystem as Ecosystem];
  return !!rule && rule.test(name);
}

// Advisory data sometimes gives a git commit (from a GIT range) as the "fixed" value. It is not
// something a package manager can install, so never put it in a command.
const COMMIT_HASH = /^[0-9a-f]{12,64}$/i;

function isCommitHash(version: string): boolean {
  return COMMIT_HASH.test(version) && /[a-f]/i.test(version);
}

export function isSafeVersion(version: string, ecosystem?: string): boolean {
  if (isCommitHash(version)) return false;
  return SAFE_VERSION.test(version) || (ecosystem === 'Docker' && SAFE_IMAGE_REF.test(version));
}

function isSafeFolder(folder: string): boolean {
  return SAFE_FOLDER.test(folder) && !folder.split('/').includes('..');
}

/** Text placed after `#` in a script must never contain a line break, or it would stop being a comment. */
export function toCommentText(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ');
}

// ---------------------------------------------------------------------------------------------
// Where a package came from: folder, package manager, direct or indirect.
// ---------------------------------------------------------------------------------------------

/** Manifest types that list the project's own (direct) dependencies. */
const MANIFEST_TYPES = new Set<SourceFileType>([
  'package.json',
  'pom.xml',
  'build.gradle',
  'requirements.txt',
  'pyproject.toml',
  'Cargo.toml',
  'csproj',
  'go.mod',
  'Dockerfile',
  'github-actions',
]);

const NPM_LOCKS: Partial<Record<SourceFileType, PackageManager>> = {
  'pnpm-lock.yaml': 'pnpm',
  'yarn.lock': 'yarn',
  'bun.lock': 'bun',
  'package-lock.json': 'npm',
};

function stripStage(source: string | undefined): string | undefined {
  return source ? source.replace(/ \(stage: .*\)$/, '') : undefined;
}

export function folderOf(file: string | undefined): string {
  if (!file) return '';
  const norm = file.replace(/\\/g, '/');
  const i = norm.lastIndexOf('/');
  return i < 0 ? '' : norm.slice(0, i);
}

function normalizeName(ecosystem: string, name: string): string {
  const lower = name.toLowerCase();
  return ecosystem === 'PyPI' ? lower.replace(/[-_.]+/g, '-') : lower;
}

interface FolderInfo {
  readonly manifestEcosystems: Set<string>;
  readonly directNames: Set<string>; // `${ecosystem}::${normalizedName}`
  readonly fileTypes: Set<SourceFileType>;
}

interface InventoryIndex {
  readonly byFileAndName: Map<string, ParsedPackage>;
  readonly typeByFile: Map<string, SourceFileType>;
  readonly folders: Map<string, FolderInfo>;
}

function indexInventory(packages: readonly ParsedPackage[]): InventoryIndex {
  const byFileAndName = new Map<string, ParsedPackage>();
  const typeByFile = new Map<string, SourceFileType>();
  const folders = new Map<string, FolderInfo>();
  for (const pkg of packages) {
    const file = stripStage(pkg.sourceFile) ?? '';
    typeByFile.set(file, pkg.sourceType);
    byFileAndName.set(`${file}::${normalizeName(pkg.ecosystem, pkg.name)}`, pkg);
    const folder = folderOf(file);
    let info = folders.get(folder);
    if (!info) {
      info = { manifestEcosystems: new Set(), directNames: new Set(), fileTypes: new Set() };
      folders.set(folder, info);
    }
    info.fileTypes.add(pkg.sourceType);
    if (MANIFEST_TYPES.has(pkg.sourceType)) {
      info.manifestEcosystems.add(pkg.ecosystem);
      info.directNames.add(`${pkg.ecosystem}::${normalizeName(pkg.ecosystem, pkg.name)}`);
    }
  }
  return { byFileAndName, typeByFile, folders };
}

function detectManager(
  ecosystem: string,
  sourceType: SourceFileType | undefined,
  folder: FolderInfo | undefined
): PackageManager {
  switch (ecosystem) {
    case 'npm': {
      if (sourceType && NPM_LOCKS[sourceType]) return NPM_LOCKS[sourceType] as PackageManager;
      for (const lock of ['pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'package-lock.json'] as const) {
        if (folder?.fileTypes.has(lock)) return NPM_LOCKS[lock] as PackageManager;
      }
      return 'npm';
    }
    case 'Maven':
      return sourceType === 'build.gradle' ? 'gradle' : 'maven';
    case 'PyPI':
      if (sourceType === 'poetry.lock' || folder?.fileTypes.has('poetry.lock')) return 'poetry';
      if (sourceType === 'uv.lock' || folder?.fileTypes.has('uv.lock')) return 'uv';
      return 'pip';
    case 'Go':
      return 'go';
    case 'crates.io':
      return 'cargo';
    case 'NuGet':
      return 'dotnet';
    case 'RubyGems':
      return 'bundler';
    case 'Packagist':
      return 'composer';
    case 'Docker':
      return 'docker';
    case 'GitHub Actions':
      return 'github-actions';
    default:
      return 'generic';
  }
}

function detectDependency(
  ecosystem: string,
  name: string,
  sourceType: SourceFileType | undefined,
  folder: FolderInfo | undefined
): DependencyKind {
  if (sourceType && MANIFEST_TYPES.has(sourceType)) return 'direct';
  if (!folder || !folder.manifestEcosystems.has(ecosystem)) return 'unknown';
  return folder.directNames.has(`${ecosystem}::${normalizeName(ecosystem, name)}`) ? 'direct' : 'transitive';
}

// ---------------------------------------------------------------------------------------------
// Rendering commands for a shell. Every argument is built from validated tokens (no quotes, `$`,
// backticks or backslashes), so quoting only has to cope with the shell's own syntax.
// ---------------------------------------------------------------------------------------------

/** Bash / zsh / Git Bash: quote anything beyond plain word characters (e.g. `>=`, `^`). */
function bashArg(arg: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(arg) ? arg : `"${arg}"`;
}

/**
 * Windows PowerShell 5.1+: single-quote anything but plain words. This matters: an argument that
 * starts with `@` is read as splatting (`@babel/core`), and `-Dmaven.prop=x` is split at the dot.
 */
function psArg(arg: string): string {
  const plainWord = /^[A-Za-z0-9_][A-Za-z0-9_./@:+=-]*$/.test(arg); // no leading @ or -, no > or ^
  const plainFlag = /^--?[A-Za-z][A-Za-z0-9-]*$/.test(arg); // -q, --save-dev (no dots, no =)
  return plainWord || plainFlag ? arg : `'${arg}'`;
}

export function renderArgv(argv: readonly string[], shell: Shell): string {
  return argv.map(shell === 'powershell' ? psArg : bashArg).join(' ');
}

/** A command action's text for the given shell (edits and instructions are returned unchanged). */
export function renderCommand(action: FixAction, shell: Shell): string {
  return action.argv ? renderArgv(action.argv, shell) : action.text;
}

const cmd = (...argv: string[]): FixAction => ({ kind: 'command', text: renderArgv(argv, 'bash'), argv });

/**
 * One line that upgrades, runs the tests, and restores the old version if the upgrade or the
 * tests fail. Bash: `up && test || { echo ...; revert; }` (braces, so a multi-step revert never
 * runs after a success). PowerShell: `$LASTEXITCODE` checks, because Windows PowerShell 5.1 has
 * no `&&` / `||`.
 */
export function renderSafeUpgrade(
  safe: SafeUpgrade,
  shell: Shell,
  label: string,
  testCommand?: string
): string {
  const test = testCommand?.trim() || renderArgv(safe.test, shell);
  const message = `Upgrade or tests failed: restoring ${label}`;
  if (shell === 'bash') {
    const up = safe.upgrade.map((a) => renderArgv(a, 'bash')).join(' && ');
    const back = safe.revert.map((a) => renderArgv(a, 'bash')).join(' && ');
    return `${up} && ${test} || { echo '${message}'; ${back}; }`;
  }
  const [first, ...rest] = safe.upgrade.map((a) => renderArgv(a, 'powershell'));
  const chain = [first, ...rest.map((c) => `if ($LASTEXITCODE -eq 0) { ${c} }`), `if ($LASTEXITCODE -eq 0) { ${test} }`];
  const [r1, ...rRest] = safe.revert.map((a) => renderArgv(a, 'powershell'));
  const back = [r1, ...rRest.map((c) => `if ($LASTEXITCODE -eq 0) { ${c} }`)].join('; ');
  return `${chain.join('; ')}; if ($LASTEXITCODE -ne 0) { Write-Host '${message}'; ${back} }`;
}

// ---------------------------------------------------------------------------------------------
// Fix actions per ecosystem / package manager.
// ---------------------------------------------------------------------------------------------

interface ActionInput {
  readonly ecosystem: string;
  readonly name: string;
  readonly version: string;
  readonly scope: 'runtime' | 'dev';
  readonly dependency: DependencyKind;
  readonly manager: PackageManager;
  readonly sourceFile?: string;
  /** Maven: the property the version comes from (`log4j2.version` for `${log4j2.version}`). */
  readonly property?: string;
  /** Maven: the <version> is a plain literal (not built from properties). */
  readonly literalVersion?: boolean;
}

/**
 * How a pom.xml <version> is written: `${prop}` (exactly one property), a plain literal, or
 * anything else (e.g. `${x}-SNAPSHOT`), which no versions-plugin command can update reliably.
 */
function mavenVersionSource(rawVersion: string | undefined): { property?: string; literal: boolean } {
  if (!rawVersion) return { literal: false };
  const prop = /^\$\{([A-Za-z0-9_.-]+)\}$/.exec(rawVersion.trim());
  if (prop && SAFE_PROPERTY.test(prop[1])) return { property: prop[1], literal: false };
  return { literal: !rawVersion.includes('${') };
}

const NPM_TOOLS: Record<string, { add: string[]; dev: string; install: string[] }> = {
  npm: { add: ['npm', 'install'], dev: '--save-dev', install: ['npm', 'install'] },
  yarn: { add: ['yarn', 'add'], dev: '--dev', install: ['yarn', 'install'] },
  pnpm: { add: ['pnpm', 'add'], dev: '--save-dev', install: ['pnpm', 'install'] },
  bun: { add: ['bun', 'add'], dev: '--dev', install: ['bun', 'install'] },
};

const TEST_COMMANDS: Partial<Record<PackageManager, string[]>> = {
  npm: ['npm', 'test'],
  yarn: ['yarn', 'test'],
  pnpm: ['pnpm', 'test'],
  bun: ['bun', 'run', 'test'],
  maven: ['mvn', '-q', 'test'],
  pip: ['python', '-m', 'pytest'],
  poetry: ['poetry', 'run', 'pytest'],
  uv: ['uv', 'run', 'pytest'],
  go: ['go', 'test', './...'],
  cargo: ['cargo', 'test'],
  dotnet: ['dotnet', 'test'],
  composer: ['composer', 'test'],
};

function npmOverride(manager: PackageManager, name: string, version: string): string {
  const entry = `"${name}": "${version}"`;
  if (manager === 'yarn') return `"resolutions": {\n  ${entry}\n}`;
  if (manager === 'pnpm') return `"pnpm": {\n  "overrides": {\n    ${entry}\n  }\n}`;
  return `"overrides": {\n  ${entry}\n}`;
}

function mavenCoords(name: string): { group: string; artifact: string } {
  const [group, artifact] = name.split(':');
  return { group, artifact };
}

/**
 * Commands that set this exact version directly in the manifest / lockfile, or null when that
 * is not possible by command (file edits, overrides, Gradle, Docker, Bundler, ...).
 * Used for both the upgrade and the rollback of a safe upgrade.
 */
function setVersionCommands(a: ActionInput, version: string, exact: boolean): string[][] | null {
  const { name, scope, dependency, manager } = a;
  switch (a.ecosystem) {
    case 'npm': {
      if (dependency === 'transitive') return null;
      const tool = NPM_TOOLS[manager] ?? NPM_TOOLS.npm;
      return [[...tool.add, `${name}@${version}`, ...(scope === 'dev' ? [tool.dev] : [])]];
    }
    case 'Maven': {
      if (manager !== 'maven' || dependency !== 'direct') return null;
      // versions:use-dep-version silently does nothing when the version comes from a property,
      // so pick the command that matches how the version is written, or none at all.
      if (a.property) {
        return [['mvn', '-q', 'versions:set-property', `-Dproperty=${a.property}`, `-DnewVersion=${version}`, '-DgenerateBackupPoms=false']];
      }
      if (!a.literalVersion) return null;
      const { group, artifact } = mavenCoords(name);
      return [
        ['mvn', '-q', 'versions:use-dep-version', `-Dincludes=${group}:${artifact}`, `-DdepVersion=${version}`, '-DforceVersion=true', '-DgenerateBackupPoms=false'],
      ];
    }
    case 'PyPI': {
      const spec = `${name}${exact ? '==' : '>='}${version}`;
      if (manager === 'poetry') return [['poetry', 'add', spec, ...(scope === 'dev' ? ['--group', 'dev'] : [])]];
      if (manager === 'uv') return [['uv', 'add', spec, ...(scope === 'dev' ? ['--dev'] : [])]];
      return [['pip', 'install', `${name}==${version}`]];
    }
    case 'Go':
      return [['go', 'get', `${name}@v${version.replace(/^v/, '')}`], ['go', 'mod', 'tidy']];
    case 'crates.io':
      return dependency === 'direct'
        ? [['cargo', 'add', `${name}@${version}`]]
        : [['cargo', 'update', '-p', name, '--precise', version]];
    case 'NuGet':
      return [['dotnet', 'add', 'package', name, '--version', version]];
    case 'Packagist':
      return [['composer', 'require', `${name}:${exact ? version : `^${version}`}`]];
    default:
      return null;
  }
}

function buildActions(a: ActionInput): FixAction[] {
  const { name, version, scope, dependency, manager } = a;
  const file = (fallback: string) => (a.sourceFile && /package\.json$|pom\.xml$|build\.gradle$|requirements\.txt$|pyproject\.toml$|Cargo\.toml$|Dockerfile$/.test(a.sourceFile) ? a.sourceFile : fallback);
  const direct = setVersionCommands(a, version, false);
  switch (a.ecosystem) {
    case 'npm': {
      const tool = NPM_TOOLS[manager] ?? NPM_TOOLS.npm;
      const pkgJson = folderOf(a.sourceFile) ? `${folderOf(a.sourceFile)}/package.json` : 'package.json';
      if (dependency === 'transitive' || !direct) {
        return [
          { kind: 'edit', file: pkgJson, text: npmOverride(manager, name, version) },
          cmd(...tool.install),
        ];
      }
      const actions: FixAction[] = direct.map((argv) => cmd(...argv));
      if (dependency === 'unknown') {
        actions.push({
          kind: 'manual',
          text: `If ${name} is not listed in your package.json, it is an indirect dependency: instead of the command above, add this to package.json and run "${tool.install.join(' ')}":\n${npmOverride(manager, name, version)}`,
        });
      }
      return actions;
    }
    case 'Maven': {
      const { group, artifact } = mavenCoords(name);
      if (manager === 'gradle') {
        if (dependency === 'transitive' || dependency === 'unknown') {
          return [
            {
              kind: 'edit',
              file: file('build.gradle'),
              text: `dependencies {\n  constraints {\n    implementation('${group}:${artifact}:${version}')\n  }\n}`,
            },
          ];
        }
        return [{ kind: 'edit', file: file('build.gradle'), text: `implementation '${group}:${artifact}:${version}'` }];
      }
      if (dependency === 'direct') {
        // Run the versions plugin to rewrite pom.xml, or make the same change by hand.
        const edit: FixAction =
          a.property
            ? { kind: 'edit', file: file('pom.xml'), text: `<${a.property}>${version}</${a.property}>` }
            : {
                kind: 'edit',
                file: file('pom.xml'),
                text: `<dependency>\n  <groupId>${group}</groupId>\n  <artifactId>${artifact}</artifactId>\n  <version>${version}</version>\n</dependency>`,
              };
        return direct ? [...direct.map((argv) => cmd(...argv)), { ...edit, alternative: true }] : [edit];
      }
      return [
        {
          kind: 'edit',
          file: file('pom.xml'),
          text: `<dependencyManagement>\n  <dependencies>\n    <dependency>\n      <groupId>${group}</groupId>\n      <artifactId>${artifact}</artifactId>\n      <version>${version}</version>\n    </dependency>\n  </dependencies>\n</dependencyManagement>`,
        },
      ];
    }
    case 'PyPI': {
      if (manager === 'poetry' || manager === 'uv') return (direct ?? []).map((argv) => cmd(...argv));
      if (a.sourceFile?.endsWith('requirements.txt')) {
        return [
          { kind: 'edit', file: a.sourceFile, text: `${name}==${version}` },
          cmd('pip', 'install', '-r', a.sourceFile.split('/').pop() as string),
        ];
      }
      if (a.sourceFile?.endsWith('pyproject.toml')) {
        return [{ kind: 'edit', file: a.sourceFile, text: `"${name}>=${version}"` }];
      }
      return [cmd('pip', 'install', `${name}>=${version}`)];
    }
    case 'Go':
    case 'crates.io':
    case 'NuGet':
    case 'Packagist':
      return (direct ?? []).map((argv) => cmd(...argv));
    case 'RubyGems':
      return [
        cmd('bundle', 'update', '--conservative', name),
        { kind: 'manual', text: `Make sure your Gemfile allows ${name} ${version} or newer, e.g. gem "${name}", ">= ${version}".` },
      ];
    case 'Docker':
      // The fix is either a new tag for the same image or a full replacement image reference.
      return [{ kind: 'edit', file: file('Dockerfile'), text: `FROM ${version.includes(':') ? version : `${name}:${version}`}` }];
    case 'GitHub Actions':
      return [{ kind: 'edit', file: a.sourceFile || '.github/workflows/*.yml', text: `uses: ${name}@${version}` }];
    default:
      return [{ kind: 'manual', text: `Upgrade ${name} to ${version} or later (no automatic command for ${a.ecosystem}).` }];
  }
}

/** Upgrade + test + rollback, when both versions can be set by command. */
function buildSafeUpgrade(a: ActionInput, currentVersion: string): SafeUpgrade | undefined {
  const test = TEST_COMMANDS[a.manager];
  if (!test || !currentVersion || currentVersion === a.version) return undefined;
  if (!isSafeVersion(currentVersion, a.ecosystem) || currentVersion.includes(':')) return undefined;
  const upgrade = setVersionCommands(a, a.version, false);
  const revert = setVersionCommands(a, currentVersion, true);
  if (!upgrade || !revert) return undefined;
  const note =
    a.manager === 'pip' && a.sourceFile?.endsWith('requirements.txt')
      ? `If the tests pass, also set ${a.name}==${a.version} in ${a.sourceFile}.`
      : undefined;
  return { upgrade, test, revert, ...(note ? { note } : {}) };
}

function bumpKind(cur: string, target: string): UpgradeStep['bump'] {
  const a = cur.replace(/^v/, '').split(/[.+-]/).map((n) => parseInt(n, 10));
  const b = target.replace(/^v/, '').split(/[.+-]/).map((n) => parseInt(n, 10));
  if ([a[0], b[0]].some((n) => Number.isNaN(n))) return 'unknown';
  if (a[0] !== b[0]) return 'major';
  if ((a[1] ?? 0) !== (b[1] ?? 0)) return 'minor';
  return 'patch';
}

function today(): string {
  return new Date().toISOString().slice(0, 10);
}

function isDismissed(finding: CorrelatedFinding, options: UpgradePlanOptions): boolean {
  if (options.includeWaived || !options.triageNotes) return false;
  return isWaived(options.triageNotes[finding.id], options.today ?? today()) === 'VALID';
}

function currentVersionOf(f: CorrelatedFinding): string {
  return f.manifestVersion || f.artifactVersion || f.vitVersion || '';
}

function bySeverity<T extends { hasKev: boolean; maxCvss: number; packageName: string }>(
  count: (item: T) => number
) {
  return (a: T, b: T) =>
    Number(b.hasKev) - Number(a.hasKev) ||
    count(b) - count(a) ||
    b.maxCvss - a.maxCvss ||
    a.packageName.localeCompare(b.packageName);
}

/**
 * Groups findings so a single package change fixes as many of them as possible, per project folder,
 * with ready-to-use fix actions. Order: actively exploited (KEV) first, then the upgrades that fix
 * the most CVEs, then the highest CVSS.
 */
export function buildUpgradePlan(
  findings: readonly CorrelatedFinding[],
  options: UpgradePlanOptions = {}
): UpgradeStep[] {
  const index = indexInventory(options.packages ?? []);
  type Group = {
    ecosystem: string;
    packageName: string;
    currentVersion: string;
    targetVersion: string;
    folder: string;
    sourceFile?: string;
    sourceType?: SourceFileType;
    rawVersion?: string;
    scope: 'runtime' | 'dev';
    maxCvss: number;
    hasKev: boolean;
    ids: string[];
    cves: Set<string>;
  };
  const groups = new Map<string, Group>();

  for (const f of findings) {
    if (!f.fixedVersion || isDismissed(f, options)) continue;
    const sourceFile = stripStage(f.manifestSource);
    const folder = folderOf(sourceFile);
    const pkg = sourceFile
      ? index.byFileAndName.get(`${sourceFile}::${normalizeName(f.ecosystem, f.packageName)}`)
      : undefined;
    const sourceType = (sourceFile && index.typeByFile.get(sourceFile)) || pkg?.sourceType;
    const key = `${f.ecosystem}::${normalizeName(f.ecosystem, f.packageName)}::${folder}`;
    const current = currentVersionOf(f);
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, {
        ecosystem: f.ecosystem,
        packageName: f.packageName,
        currentVersion: current,
        targetVersion: f.fixedVersion,
        folder,
        sourceFile,
        sourceType,
        rawVersion: pkg?.rawVersion,
        scope: f.scope,
        maxCvss: f.cvssScore,
        hasKev: !!f.kevEntry,
        ids: [f.id],
        cves: new Set([f.cveId]),
      });
      continue;
    }
    // The highest fixed version satisfies every advisory for this package.
    if (compareVersions(f.fixedVersion, existing.targetVersion) > 0) existing.targetVersion = f.fixedVersion;
    if (current && (!existing.currentVersion || compareVersions(current, existing.currentVersion) < 0)) {
      existing.currentVersion = current;
    }
    // Prefer the project's own manifest as the place to make the change.
    if (sourceType && MANIFEST_TYPES.has(sourceType) && !(existing.sourceType && MANIFEST_TYPES.has(existing.sourceType))) {
      existing.sourceFile = sourceFile;
      existing.sourceType = sourceType;
      existing.rawVersion = pkg?.rawVersion ?? existing.rawVersion;
    }
    if (f.scope === 'runtime') existing.scope = 'runtime';
    existing.maxCvss = Math.max(existing.maxCvss, f.cvssScore);
    existing.hasKev = existing.hasKev || !!f.kevEntry;
    existing.ids.push(f.id);
    existing.cves.add(f.cveId);
  }

  const steps = [...groups.values()].map((g): UpgradeStep => {
    const folderInfo = index.folders.get(g.folder);
    const manager = detectManager(g.ecosystem, g.sourceType, folderInfo);
    const dependency = detectDependency(g.ecosystem, g.packageName, g.sourceType, folderInfo);
    const safe = isSafePackageName(g.ecosystem, g.packageName) && isSafeVersion(g.targetVersion, g.ecosystem);
    const maven = g.ecosystem === 'Maven' ? mavenVersionSource(g.rawVersion) : undefined;
    const input: ActionInput = {
      ecosystem: g.ecosystem,
      name: g.packageName,
      version: g.targetVersion,
      scope: g.scope,
      dependency,
      manager,
      sourceFile: g.sourceFile && isSafeFolder(g.sourceFile) ? g.sourceFile : undefined,
      property: maven?.property,
      literalVersion: maven?.literal,
    };
    const safeUpgrade = safe ? buildSafeUpgrade(input, g.currentVersion) : undefined;
    const actions: FixAction[] = safe
      ? buildActions(input)
      : [
          {
            kind: 'manual',
            text: isCommitHash(g.targetVersion)
              ? 'The advisory names a source commit, not a release, as the fix. Check the advisory for the first release that includes it, then upgrade to that release.'
              : 'Upgrade this package to the fixed version by hand: its name or version contains characters VulnLens will not put into a command.',
          },
        ];
    return {
      ecosystem: g.ecosystem,
      packageName: g.packageName,
      currentVersion: g.currentVersion,
      targetVersion: g.targetVersion,
      bump: isCommitHash(g.targetVersion) ? 'unknown' : bumpKind(g.currentVersion, g.targetVersion),
      resolvesFindingIds: g.ids,
      resolvesCves: [...g.cves],
      maxCvss: g.maxCvss,
      hasKev: g.hasKev,
      folder: g.folder,
      sourceFile: g.sourceFile,
      packageManager: manager,
      dependency,
      scope: g.scope,
      actions,
      ...(safeUpgrade ? { safeUpgrade } : {}),
      safe,
    };
  });
  return steps.sort(bySeverity((s: UpgradeStep) => s.resolvesCves.length));
}

/** Vulnerable packages that have no fixed version published yet (dismissed findings left out). */
export function buildUnfixableList(
  findings: readonly CorrelatedFinding[],
  options: UpgradePlanOptions = {}
): UnfixableItem[] {
  const groups = new Map<string, { item: Omit<UnfixableItem, 'cves'>; cves: Set<string> }>();
  for (const f of findings) {
    if (f.fixedVersion || isDismissed(f, options)) continue;
    const key = `${f.ecosystem}::${normalizeName(f.ecosystem, f.packageName)}`;
    const existing = groups.get(key);
    if (!existing) {
      groups.set(key, {
        item: {
          ecosystem: f.ecosystem,
          packageName: f.packageName,
          currentVersion: currentVersionOf(f),
          findingIds: [f.id],
          maxCvss: f.cvssScore,
          hasKev: !!f.kevEntry,
        },
        cves: new Set([f.cveId]),
      });
      continue;
    }
    existing.item.findingIds.push(f.id);
    existing.cves.add(f.cveId);
    existing.item = {
      ...existing.item,
      maxCvss: Math.max(existing.item.maxCvss, f.cvssScore),
      hasKev: existing.item.hasKev || !!f.kevEntry,
    };
  }
  return [...groups.values()]
    .map(({ item, cves }) => ({ ...item, cves: [...cves] }))
    .sort(bySeverity((u: UnfixableItem) => u.cves.length));
}

/** The plan step that fixes a given finding, if any. */
export function findStepForFinding(steps: readonly UpgradeStep[], findingId: string): UpgradeStep | undefined {
  return steps.find((s) => s.resolvesFindingIds.includes(findingId));
}

export interface ScriptOptions {
  /** Bash (default; also zsh / Git Bash) or Windows PowerShell. */
  readonly shell?: Shell;
  /** Upgrade, run the tests, and roll back each upgrade whose tests fail. */
  readonly withTests?: boolean;
}

/**
 * A reviewable script. Commands for a sub-folder run in that folder (a subshell in Bash,
 * Push-Location in PowerShell); edits and instructions are comments kept on a single line.
 */
export function buildUpgradeCommands(steps: readonly UpgradeStep[], options: ScriptOptions = {}): string {
  const shell = options.shell ?? 'bash';
  const lines: string[] = [
    '# VulnLens fix plan: review each change before running it (a major upgrade may break your build).',
    '# Run from your project root. Lines starting with # are notes or file edits to make by hand.',
  ];
  if (options.withTests) {
    lines.push(
      '# Each upgrade runs your tests and restores the previous version if the upgrade or tests fail.',
      '# Default test commands are used (npm test, mvn -q test, python -m pytest, ...): change them if yours differ.'
    );
  }
  const inFolder = (folder: string, line: string): string => {
    if (!folder) return line;
    if (!isSafeFolder(folder)) return `# ${line}`;
    // Nothing (not even a rollback) runs if the folder cannot be entered.
    return shell === 'powershell'
      ? `if (Push-Location '${folder}' -PassThru) { ${line}; Pop-Location }`
      : `(cd "${folder}" && { ${line}; })`;
  };
  for (const s of steps) {
    lines.push('');
    const where = s.folder ? ` [${s.folder}/]` : '';
    lines.push(
      toCommentText(
        `# ${s.packageName} ${s.currentVersion || '?'} -> ${s.targetVersion}${s.bump === 'unknown' ? '' : ` (${s.bump})`}${where} fixes ${s.resolvesCves.join(', ')}`
      )
    );
    if (options.withTests && s.safeUpgrade) {
      lines.push(inFolder(s.folder, renderSafeUpgrade(s.safeUpgrade, shell, `${s.packageName} ${s.currentVersion}`)));
      if (s.safeUpgrade.note) lines.push(toCommentText(`# ${s.safeUpgrade.note}`));
      continue;
    }
    for (const action of s.actions) {
      if (action.kind === 'command') {
        lines.push(inFolder(s.folder, renderCommand(action, shell)));
      } else if (action.kind === 'edit') {
        lines.push(toCommentText(`# ${action.alternative ? 'or, by hand, edit' : 'edit'} ${action.file ?? 'the manifest'}:`));
        for (const l of action.text.split('\n')) lines.push(toCommentText(`#   ${l}`));
      } else {
        for (const l of action.text.split('\n')) lines.push(toCommentText(`# ${l}`));
      }
    }
    if (options.withTests && s.safe) {
      lines.push('# (no automatic rollback for this one: if your tests fail, restore the files with git checkout)');
    }
  }
  return `${lines.join('\n')}\n`;
}

/** Markdown for a pull request description or a ticket. */
export function buildFixPlanMarkdown(
  steps: readonly UpgradeStep[],
  unfixable: readonly UnfixableItem[] = []
): string {
  const fixed = new Set(steps.flatMap((s) => s.resolvesFindingIds)).size;
  const out: string[] = [
    '# VulnLens fix plan',
    '',
    `${steps.length} upgrade(s) fix ${fixed} finding(s).`,
    '',
  ];
  for (const s of steps) {
    const badges = [s.bump === 'major' ? '⚠ major upgrade' : s.bump, s.hasKev ? 'actively exploited (CISA KEV)' : '', s.dependency === 'transitive' ? 'indirect dependency' : '']
      .filter(Boolean)
      .join(' · ');
    out.push(
      `## ${escapeMarkdownCell(s.packageName)} ${escapeMarkdownCell(s.currentVersion || '?')} → ${escapeMarkdownCell(s.targetVersion)}`,
      '',
      `${badges}${s.folder ? ` · in \`${escapeMarkdownCell(s.folder)}/\`` : ''}`,
      '',
      `Fixes: ${s.resolvesCves.map(escapeMarkdownCell).join(', ')} (max CVSS ${s.maxCvss.toFixed(1)})`,
      ''
    );
    for (const a of s.actions) {
      if (a.kind === 'manual') {
        out.push(`> ${a.text.split('\n').map(escapeMarkdownCell).join('\n> ')}`, '');
      } else {
        out.push(a.kind === 'edit' ? `Edit \`${escapeMarkdownCell(a.file ?? 'manifest')}\`:` : 'Run:', '', '```', a.text, '```', '');
      }
    }
  }
  if (unfixable.length > 0) {
    out.push('## No fixed version yet', '');
    for (const u of unfixable) {
      out.push(
        `- ${escapeMarkdownCell(u.packageName)} ${escapeMarkdownCell(u.currentVersion || '?')}: ${u.cves.map(escapeMarkdownCell).join(', ')}${u.hasKev ? ' (actively exploited)' : ''}`
      );
    }
    out.push('');
  }
  return out.join('\n');
}

/** Jira / Azure DevOps compatible CSV: one ticket per package upgrade. */
export function buildTicketCsv(steps: readonly UpgradeStep[]): string {
  const header = ['Summary', 'Description', 'Priority', 'Labels'];
  const rows = steps.map((s) => [
    `Upgrade ${s.packageName} ${s.currentVersion} → ${s.targetVersion}`,
    `Resolves ${s.resolvesCves.join(', ')}. Bump: ${s.bump}.${s.folder ? ` Folder: ${s.folder}.` : ''} Max CVSS ${s.maxCvss.toFixed(1)}${s.hasKev ? ' (CISA KEV)' : ''}.`,
    s.hasKev || s.maxCvss >= 9 ? 'Highest' : s.maxCvss >= 7 ? 'High' : 'Medium',
    'vulnlens,security',
  ]);
  return `${[header, ...rows].map((r) => r.map(sanitizeCsvCell).join(',')).join('\n')}\n`;
}
