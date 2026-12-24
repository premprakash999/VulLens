import { parseAgenticProfileSetting } from '@/src/lib/agentic-detection';
import { DEFAULT_POLICY, parsePolicyConfig } from '@/src/lib/policy-engine';
import type {
  AgenticProfileSetting,
  IntelligenceSource,
  NetworkMode,
  PolicyConfig,
  RefreshIntervalMinutes,
  TechStackProfile,
  ThemeMode,
  UserRole,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

/** The user-chosen settings that are persisted alongside the workspace data. */
export interface WorkspaceSettings {
  networkMode: NetworkMode;
  userRole: UserRole;
  themeMode: ThemeMode;
  alertCvssThreshold: number;
  browserNotificationsEnabled: boolean;
  intelligenceSource: IntelligenceSource;
  refreshIntervalMinutes: RefreshIntervalMinutes;
  activeProfileId: string;
  customProfiles: TechStackProfile[];
  policyConfig: PolicyConfig;
  agenticProfile: AgenticProfileSetting | null;
}

export const WORKSPACE_SETTING_KEYS: readonly (keyof WorkspaceSettings)[] = [
  'networkMode',
  'userRole',
  'themeMode',
  'alertCvssThreshold',
  'browserNotificationsEnabled',
  'intelligenceSource',
  'refreshIntervalMinutes',
  'activeProfileId',
  'customProfiles',
  'policyConfig',
  'agenticProfile',
];

/**
 * Reads the settings out of a snapshot saved by another tab. Optional fields that the snapshot
 * leaves out keep this tab's current value, as before; profiles, policy and the agentic profile
 * fall back to defaults.
 */
export function resolveSnapshotSettings(
  snapshot: WorkspaceSnapshot,
  current: WorkspaceSettings
): WorkspaceSettings {
  return {
    networkMode: snapshot.networkMode,
    userRole: snapshot.userRole || current.userRole,
    themeMode: snapshot.themeMode || current.themeMode,
    alertCvssThreshold: snapshot.alertCvssThreshold ?? current.alertCvssThreshold,
    browserNotificationsEnabled:
      snapshot.browserNotificationsEnabled ?? current.browserNotificationsEnabled,
    intelligenceSource: snapshot.intelligenceSource || current.intelligenceSource,
    refreshIntervalMinutes: snapshot.refreshIntervalMinutes ?? current.refreshIntervalMinutes,
    activeProfileId: snapshot.activeProfileId || 'profile-all',
    customProfiles: snapshot.customProfiles || [],
    policyConfig: snapshot.policyConfig ? parsePolicyConfig(snapshot.policyConfig) : DEFAULT_POLICY,
    agenticProfile: parseAgenticProfileSetting(snapshot.agenticProfile),
  };
}

/** JSON with object keys sorted, so equal settings compare equal whatever order they were built in. */
function stableStringify(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(
          Object.entries(v as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        )
      : v
  );
}

function sameSetting(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  return stableStringify(a) === stableStringify(b);
}

export interface SettingsMergeResult {
  settings: WorkspaceSettings;
  /** Settings this tab changed that are not in the stored snapshot yet: this tab must save again. */
  keptLocal: (keyof WorkspaceSettings)[];
}

/**
 * Three-way merge of settings when another tab's save arrives.
 *
 * - `base`: the settings this tab last loaded, saved or synced (what storage held, as far as
 *   this tab knows).
 * - `local`: this tab's current settings.
 * - `remote`: the settings in the snapshot the other tab just saved.
 *
 * A setting this tab changed since `base` is kept (its save had not landed yet, or lost the
 * revision race); every other setting takes the other tab's value. If both tabs changed the same
 * setting, this tab's newer edit wins, and it is saved again on top of the other tab's snapshot.
 */
export function mergeWorkspaceSettings(
  base: WorkspaceSettings,
  local: WorkspaceSettings,
  remote: WorkspaceSettings
): SettingsMergeResult {
  const settings = { ...remote };
  const keptLocal: (keyof WorkspaceSettings)[] = [];
  for (const key of WORKSPACE_SETTING_KEYS) {
    if (sameSetting(local[key], base[key])) continue;
    (settings as Record<keyof WorkspaceSettings, unknown>)[key] = local[key];
    if (!sameSetting(local[key], remote[key])) keptLocal.push(key);
  }
  return { settings, keptLocal };
}
