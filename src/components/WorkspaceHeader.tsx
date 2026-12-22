import React from 'react';
import {
  BarChart3,
  Briefcase,
  Code2,
  FlaskConical,
  HelpCircle,
  Home,
  Layers,
  Moon,
  Package,
  Radar,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Upload,
  WifiOff,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import type { ActiveScreen } from '@/src/hooks/useVulnLensWorkspace';
import { CountdownLabel } from '@/src/components/ui/countdown-label';
import type { SourceFetchStatus } from '@/src/lib/threat-radar';
import { cn } from '@/src/lib/utils';
import type {
  NetworkMode,
  RefreshIntervalMinutes,
  ThemeMode,
  UserRole,
} from '@/src/types/vulnlens';

interface WorkspaceHeaderProps {
  readonly activeScreen: ActiveScreen;
  readonly userRole: UserRole;
  readonly themeMode: ThemeMode;
  readonly networkMode: NetworkMode;
  readonly refreshIntervalMinutes: RefreshIntervalMinutes;
  readonly nextRefreshAt: number | null;
  readonly isRadarSyncing: boolean;
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly findingsCount: number;
  readonly radarCount: number;
  readonly documentsCount: number;
  readonly blockedAuditCount: number;
  readonly onChangeScreen: (screen: ActiveScreen) => void;
  readonly onChangeRole: (role: UserRole) => void;
  readonly onToggleTheme: () => void;
  readonly onChangeNetworkMode: (mode: NetworkMode) => void;
  readonly onRefreshRadarNow: () => void;
  readonly onOpenHelp: (tab: 'guide' | 'selftest' | 'faq') => void;
}

const ROLE_OPTIONS: ReadonlyArray<{
  readonly id: UserRole;
  readonly label: string;
  readonly icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'dev', label: 'Developer', icon: Code2 },
  { id: 'architect', label: 'Architect', icon: Layers },
  { id: 'po', label: 'Product Owner', icon: Briefcase },
  { id: 'manager', label: 'Manager', icon: BarChart3 },
  { id: 'seceng', label: 'Security Eng', icon: ShieldCheck },
];

function VulnLensMark() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M12 2.25L4.25 5.4V11.3C4.25 16.25 7.55 20.6 12 21.75C16.45 20.6 19.75 16.25 19.75 11.3V5.4L12 2.25Z"
        className="stroke-foreground fill-muted"
        strokeWidth="1.65"
      />
      <circle
        cx="12"
        cy="11.5"
        r="3.1"
        className="stroke-primary"
        strokeWidth="1.75"
      />
      <path
        d="M14.3 13.8L16.6 16.1"
        className="stroke-foreground"
        strokeWidth="1.75"
        strokeLinecap="round"
      />
    </svg>
  );
}

export const WorkspaceHeader = React.memo(function WorkspaceHeader({
  activeScreen,
  userRole,
  themeMode,
  networkMode,
  refreshIntervalMinutes,
  nextRefreshAt,
  isRadarSyncing,
  radarLastSyncedAt,
  radarStatuses,
  findingsCount,
  radarCount,
  documentsCount,
  blockedAuditCount,
  onChangeScreen,
  onChangeRole,
  onToggleTheme,
  onChangeNetworkMode,
  onRefreshRadarNow,
  onOpenHelp,
}: WorkspaceHeaderProps) {
  const navItems: ReadonlyArray<{
    readonly id: ActiveScreen;
    readonly label: string;
    readonly icon: React.ComponentType<{ className?: string }>;
    readonly count?: number;
  }> = [
    { id: 'home', label: 'Home', icon: Home },
    {
      id: 'repo',
      label: 'Repo Queue',
      icon: ShieldAlert,
      count: findingsCount > 0 ? findingsCount : undefined,
    },
    {
      id: 'radar',
      label: 'Threat Radar',
      icon: Radar,
      count: radarCount > 0 ? radarCount : undefined,
    },
    { id: 'advisor', label: 'Library Advisor', icon: Package },
    { id: 'fixes', label: 'Code Fixes', icon: Code2 },
  ];

  const mobileNavItems: ReadonlyArray<{
    readonly id: ActiveScreen;
    readonly label: string;
    readonly icon: React.ComponentType<{ className?: string }>;
  }> = [...navItems, { id: 'settings', label: 'Upload', icon: Upload }];

  const liveFeedCount = radarStatuses.filter((s) => s.state === 'live').length;
  const isHome = activeScreen === 'home';

  return (
    <>
      <header className="sticky top-0 z-40 border-b border-border/75 bg-background/80 backdrop-blur-xl supports-[backdrop-filter]:bg-background/72">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-6">
          <button
            type="button"
            onClick={() => onChangeScreen('home')}
            className="flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-md"
          >
            <VulnLensMark />
            <span className="text-[15px] font-semibold tracking-[-0.02em] text-foreground">
              VulnLens
            </span>
          </button>

          <nav
            aria-label="Primary workspace navigation"
            className="hidden lg:flex items-center gap-7"
          >
            {navItems.map((item) => {
              const active = activeScreen === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => onChangeScreen(item.id)}
                  className={cn(
                    'relative h-14 inline-flex items-center text-[13px] tracking-[-0.01em] transition-colors duration-150 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    active
                      ? 'text-foreground font-semibold'
                      : 'text-muted-foreground font-normal hover:text-foreground'
                  )}
                >
                  <span>{item.label}</span>
                  {item.count !== undefined && item.count > 0 && (
                    <span className="ml-1.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                      {item.count}
                    </span>
                  )}
                  {active && (
                    <span
                      aria-hidden="true"
                      className="absolute inset-x-0 bottom-0 h-[1.5px] bg-foreground rounded-full"
                    />
                  )}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <Button
              type="button"
              variant={activeScreen === 'settings' ? 'monochrome' : 'outline'}
              size="sm"
              className="hidden sm:inline-flex h-8 px-3 rounded-full text-xs whitespace-nowrap shrink-0"
              onClick={() => onChangeScreen('settings')}
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Upload</span>
              {documentsCount > 0 && (
                <span className="font-mono text-[11px] tabular-nums opacity-75">
                  {documentsCount}
                </span>
              )}
            </Button>

            <div
              role="group"
              aria-label="Network mode switch"
              className="inline-flex items-center rounded-full border border-border bg-muted/70 p-0.5"
            >
              <button
                type="button"
                aria-pressed={networkMode === 'LIVE_OSV'}
                onClick={() => onChangeNetworkMode('LIVE_OSV')}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer',
                  networkMode === 'LIVE_OSV'
                    ? 'bg-card text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground'
                )}
              >
                <Radio
                  className={cn(
                    'h-3 w-3',
                    networkMode === 'LIVE_OSV'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-muted-foreground'
                  )}
                />
                <span>Live</span>
              </button>
              <button
                type="button"
                aria-pressed={networkMode === 'AIR_GAPPED'}
                onClick={() => onChangeNetworkMode('AIR_GAPPED')}
                className={cn(
                  'inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] font-medium transition-all duration-150 whitespace-nowrap shrink-0 cursor-pointer',
                  networkMode === 'AIR_GAPPED'
                    ? 'bg-card text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground'
                )}
              >
                <WifiOff
                  className={cn(
                    'h-3 w-3',
                    networkMode === 'AIR_GAPPED'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-muted-foreground'
                  )}
                />
                <span>Air-Gap</span>
              </button>
            </div>

            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-8 w-8 rounded-full shrink-0"
              onClick={() => onOpenHelp('guide')}
              title="Help, FAQ & Verification"
              aria-label="Help, FAQ and Verification"
            >
              <HelpCircle className="h-4 w-4" />
            </Button>

            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="h-8 w-8 rounded-full shrink-0"
              onClick={onToggleTheme}
              title={themeMode === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode'}
              aria-label={themeMode === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode'}
            >
              {themeMode === 'light' ? (
                <Moon className="h-4 w-4" />
              ) : (
                <Sun className="h-4 w-4 text-amber-400" />
              )}
            </Button>
          </div>
        </div>
      </header>

      <div className={cn('border-b border-border/75 bg-muted/40', isHome && 'lg:hidden')}>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-2 flex flex-wrap items-center justify-between gap-2.5">
          <nav
            aria-label="Mobile workspace navigation"
            className={cn(
              'flex lg:hidden items-center gap-1 w-full overflow-x-auto',
              !isHome && 'pb-1.5 border-b border-border/70'
            )}
          >
            {mobileNavItems.map((item) => {
              const Icon = item.icon;
              const active = activeScreen === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => onChangeScreen(item.id)}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer transition-colors',
                    active
                      ? 'bg-foreground text-background'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  <Icon className="h-3.5 w-3.5" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>

          {!isHome && (
            <>
              <div className="flex items-center gap-2.5 min-w-0 max-w-full">
                <span className="text-[11px] font-medium text-muted-foreground hidden md:inline shrink-0">
                  Profile
                </span>
                <div
                  role="group"
                  aria-label="Workspace role profile"
                  className="hidden md:inline-flex items-center rounded-full border border-border bg-card p-0.5 max-w-full overflow-x-auto"
                >
                  {ROLE_OPTIONS.map((role) => {
                    const Icon = role.icon;
                    const active = userRole === role.id;
                    return (
                      <button
                        key={role.id}
                        type="button"
                        aria-pressed={active}
                        onClick={() => onChangeRole(role.id)}
                        className={cn(
                          'inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer',
                          active
                            ? 'bg-foreground text-background'
                            : 'text-muted-foreground hover:text-foreground'
                        )}
                      >
                        <Icon className="h-3 w-3" />
                        <span>{role.label}</span>
                      </button>
                    );
                  })}
                </div>
                <div className="md:hidden w-40">
                  <Select value={userRole} onValueChange={(v) => onChangeRole(v as UserRole)}>
                    <SelectTrigger className="h-7 text-xs bg-card" aria-label="Select role profile">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {ROLE_OPTIONS.map((r) => (
                        <SelectItem key={r.id} value={r.id}>
                          {r.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs min-w-0">
                <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                  {networkMode === 'LIVE_OSV' ? (
                    <>
                      <span className="font-medium text-emerald-700 dark:text-emerald-400">
                        Live Intel
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {liveFeedCount > 0
                          ? `${liveFeedCount}/${radarStatuses.length} feeds live`
                          : radarStatuses.length > 0
                          ? 'Cached'
                          : 'Connecting...'}
                      </span>
                      {radarLastSyncedAt && (
                        <span className="hidden xl:inline font-mono tabular-nums">
                          {new Date(radarLastSyncedAt).toLocaleTimeString()}
                        </span>
                      )}
                    </>
                  ) : (
                    <>
                      <span className="font-medium text-amber-700 dark:text-amber-400">
                        Air-Gap Active
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        Local only ({blockedAuditCount} blocked)
                      </span>
                    </>
                  )}
                </div>

                <div className="flex items-center gap-1.5 shrink-0">
                  {networkMode === 'LIVE_OSV' && (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={isRadarSyncing}
                      onClick={onRefreshRadarNow}
                      className="h-7 px-2.5 rounded-full text-[11px] bg-card font-mono tabular-nums whitespace-nowrap shrink-0"
                      title="Sync live feeds now"
                    >
                      <RefreshCw className={cn('h-3 w-3', isRadarSyncing && 'animate-spin')} />
                      <span>
                        <CountdownLabel
                          nextRefreshAt={refreshIntervalMinutes > 0 ? nextRefreshAt : null}
                          fallback="Sync"
                        />
                      </span>
                    </Button>
                  )}

                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 px-2.5 rounded-full text-[11px] bg-card whitespace-nowrap shrink-0"
                    onClick={() => onOpenHelp('selftest')}
                  >
                    <FlaskConical className="h-3 w-3 text-primary" />
                    <span>Verify</span>
                  </Button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </>
  );
});
