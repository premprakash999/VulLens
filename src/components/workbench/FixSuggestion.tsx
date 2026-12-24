import { AlertTriangle, FileCode2, FlaskConical, FolderOpen, Terminal, Wrench } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { CopyButton } from '@/src/components/CodeDiffView';
import {
  type FixAction,
  renderArgv,
  renderCommand,
  renderSafeUpgrade,
  type Shell,
  type UpgradeStep,
} from '@/src/lib/upgrade-planner';

const MANAGER_LABEL: Record<UpgradeStep['packageManager'], string> = {
  npm: 'npm',
  yarn: 'Yarn',
  pnpm: 'pnpm',
  bun: 'Bun',
  maven: 'Maven',
  gradle: 'Gradle',
  pip: 'pip',
  poetry: 'Poetry',
  uv: 'uv',
  go: 'Go modules',
  cargo: 'Cargo',
  dotnet: '.NET',
  bundler: 'Bundler',
  composer: 'Composer',
  docker: 'Docker',
  'github-actions': 'GitHub Actions',
  generic: 'manual',
};

const DEPENDENCY_LABEL: Record<UpgradeStep['dependency'], string> = {
  direct: 'direct dependency',
  transitive: 'indirect dependency',
  unknown: 'direct or indirect: not known',
};

const SHELL_STORAGE_KEY = 'vulnlens:fix-shell';
const SHELL_EVENT = 'vulnlens:fix-shell-change';

function defaultShell(): Shell {
  if (typeof navigator !== 'undefined' && /windows/i.test(navigator.userAgent)) return 'powershell';
  return 'bash';
}

function readShell(): Shell {
  try {
    const saved = localStorage.getItem(SHELL_STORAGE_KEY);
    if (saved === 'bash' || saved === 'powershell') return saved;
  } catch {
    // Storage unavailable (private mode, blocked): fall back to the OS default.
  }
  return defaultShell();
}

/** The shell commands are shown for: remembered across visits and shared by every fix view. */
export function useFixShell(): [Shell, (shell: Shell) => void] {
  const [shell, setShellState] = useState<Shell>(readShell);
  useEffect(() => {
    const sync = () => setShellState(readShell());
    window.addEventListener(SHELL_EVENT, sync);
    return () => window.removeEventListener(SHELL_EVENT, sync);
  }, []);
  const setShell = useCallback((next: Shell) => {
    try {
      localStorage.setItem(SHELL_STORAGE_KEY, next);
    } catch {
      // Not persisted; still applied for this view.
    }
    setShellState(next);
    window.dispatchEvent(new Event(SHELL_EVENT));
  }, []);
  return [shell, setShell];
}

export function ShellToggle({ shell, onChange }: { readonly shell: Shell; readonly onChange: (s: Shell) => void }) {
  return (
    <div
      role="group"
      aria-label="Command shell"
      className="inline-flex rounded-md border border-border bg-muted/40 p-0.5 text-[10px]"
    >
      {(
        [
          ['bash', 'Bash / Git Bash'],
          ['powershell', 'PowerShell'],
        ] as const
      ).map(([value, label]) => (
        <button
          key={value}
          type="button"
          aria-pressed={shell === value}
          onClick={() => onChange(value)}
          className={`rounded px-2 py-0.5 font-medium cursor-pointer ${
            shell === value ? 'bg-background text-foreground shadow-sm' : 'text-muted-foreground hover:text-foreground'
          }`}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

const pill = 'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium';

export function BumpBadge({ bump }: { readonly bump: UpgradeStep['bump'] }) {
  if (bump === 'major') {
    return (
      <span
        className={`${pill} border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-500/40 dark:bg-amber-950/30 dark:text-amber-300`}
        title="The major version changes: this upgrade may include breaking changes. Test before merging."
      >
        <AlertTriangle className="h-3 w-3" /> major upgrade
      </span>
    );
  }
  return (
    <span className={`${pill} border-border bg-muted/40 text-muted-foreground`}>
      {bump === 'unknown' ? 'upgrade' : `${bump} upgrade`}
    </span>
  );
}

function CodeBlock({ text }: { readonly text: string }) {
  return (
    <pre className="rounded-md border border-border bg-muted/50 px-3 py-2 text-xs font-mono text-foreground overflow-x-auto whitespace-pre">
      {text}
    </pre>
  );
}

export function FixActionBlock({ action, shell }: { readonly action: FixAction; readonly shell: Shell }) {
  if (action.kind === 'manual') {
    return <p className="text-xs text-muted-foreground whitespace-pre-wrap leading-relaxed">{action.text}</p>;
  }
  const text = renderCommand(action, shell);
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1 text-[11px] text-muted-foreground">
          {action.kind === 'command' ? (
            <>
              <Terminal className="h-3 w-3" /> Run
            </>
          ) : (
            <>
              <FileCode2 className="h-3 w-3" /> {action.alternative ? 'Or edit by hand' : 'Edit'}{' '}
              <span className="font-mono text-foreground">{action.file}</span>
            </>
          )}
        </span>
        <CopyButton text={text} />
      </div>
      <CodeBlock text={text} />
    </div>
  );
}

/** Upgrade, run the tests, and restore the previous version if either fails. */
function SafeUpgradeBlock({ step, shell }: { readonly step: UpgradeStep; readonly shell: Shell }) {
  const safe = step.safeUpgrade;
  const defaultTest = safe ? renderArgv(safe.test, shell) : '';
  const [testCommand, setTestCommand] = useState('');
  if (!safe) return null;
  const effectiveTest = testCommand.trim() || defaultTest;
  const line = renderSafeUpgrade(safe, shell, `${step.packageName} ${step.currentVersion}`, effectiveTest);
  return (
    <div
      className="space-y-2 rounded-md border border-blue-200 bg-blue-50/50 p-3 dark:border-blue-500/30 dark:bg-blue-950/20"
      data-testid="safe-upgrade"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-1 text-[11px] font-semibold text-foreground">
          <FlaskConical className="h-3.5 w-3.5" /> Upgrade, test, and roll back if tests fail
        </span>
        <CopyButton text={line} />
      </div>
      <CodeBlock text={line} />
      <label className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
        Test command
        <input
          type="text"
          value={testCommand}
          placeholder={defaultTest}
          onChange={(e) => setTestCommand(e.target.value)}
          aria-label="Test command"
          className="min-w-[12rem] flex-1 rounded border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-foreground"
        />
      </label>
      <ol className="list-decimal pl-4 text-[11px] text-muted-foreground space-y-0.5">
        <li>
          Installs <span className="font-mono">{step.packageName}</span>{' '}
          <span className="font-mono text-emerald-700 dark:text-emerald-400">{step.targetVersion}</span>
        </li>
        <li>
          Runs <span className="font-mono">{effectiveTest}</span>
        </li>
        <li>
          If the install or the tests fail, puts back <span className="font-mono">{step.currentVersion}</span>
        </li>
      </ol>
      {safe.note && <p className="text-[11px] text-amber-800 dark:text-amber-300">{safe.note}</p>}
    </div>
  );
}

interface FixSuggestionProps {
  /** The plan step that fixes this finding, if there is one. */
  readonly step?: UpgradeStep;
  readonly hasFixedVersion: boolean;
}

/** "How to fix" box in the finding detail panel: what to run or edit, where, and how risky it is. */
export function FixSuggestion({ step, hasFixedVersion }: FixSuggestionProps) {
  const [shell, setShell] = useFixShell();
  if (!step) {
    return (
      <section className="space-y-2" data-testid="fix-suggestion">
        <h3 className="text-xs font-semibold text-foreground flex items-center gap-1.5">
          <Wrench className="h-3.5 w-3.5" /> How to fix
        </h3>
        <p className="text-xs text-muted-foreground">
          {hasFixedVersion
            ? 'No upgrade command is available for this finding. Check the advisory references below.'
            : 'No fixed version has been published yet. Watch the advisory for updates, and consider mitigations (configuration, network controls) or replacing the package.'}
        </p>
      </section>
    );
  }
  const others = step.resolvesFindingIds.length - 1;
  const hasCommands = step.actions.some((a) => a.kind === 'command');
  return (
    <section className="space-y-2.5" data-testid="fix-suggestion">
      <div className="flex flex-wrap items-center gap-1.5">
        <h3 className="text-xs font-semibold text-foreground flex items-center gap-1.5 mr-1">
          <Wrench className="h-3.5 w-3.5" /> How to fix
        </h3>
        <BumpBadge bump={step.bump} />
        <span className={`${pill} border-border text-muted-foreground`}>{DEPENDENCY_LABEL[step.dependency]}</span>
        {others > 0 && (
          <span
            className={`${pill} border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/40 dark:bg-emerald-950/30 dark:text-emerald-300`}
          >
            also fixes {others} other finding{others === 1 ? '' : 's'}
          </span>
        )}
        {hasCommands && (
          <span className="ml-auto">
            <ShellToggle shell={shell} onChange={setShell} />
          </span>
        )}
      </div>
      <p className="text-xs text-foreground">
        Upgrade <span className="font-mono font-medium">{step.packageName}</span>{' '}
        <span className="font-mono text-muted-foreground">{step.currentVersion || '?'}</span> →{' '}
        <span className="font-mono font-medium text-emerald-700 dark:text-emerald-400">{step.targetVersion}</span>
        <span className="text-muted-foreground"> using {MANAGER_LABEL[step.packageManager]}</span>
      </p>
      {step.folder && (
        <p className="text-[11px] text-muted-foreground flex items-center gap-1">
          <FolderOpen className="h-3 w-3" /> Run in <span className="font-mono text-foreground">{step.folder}/</span>
        </p>
      )}
      <div className="space-y-2.5">
        {step.actions.map((action, i) => (
          <FixActionBlock key={i} action={action} shell={shell} />
        ))}
      </div>
      <SafeUpgradeBlock key={`${step.ecosystem}::${step.packageName}`} step={step} shell={shell} />
    </section>
  );
}
