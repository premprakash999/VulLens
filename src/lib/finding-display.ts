import type { LifecycleState, Severity } from '@/src/types/vulnlens';

/** Canonical Tailwind text color classes for vulnerability severities across all views. */
export const SEVERITY_TEXT: Readonly<Record<Severity, string>> = Object.freeze({
  CRITICAL: 'text-rose-700 dark:text-rose-400',
  HIGH: 'text-amber-700 dark:text-amber-400',
  MEDIUM: 'text-blue-700 dark:text-blue-400',
  LOW: 'text-muted-foreground',
});

/** Canonical presentation metadata for finding lifecycle states (compact + full labels). */
export const LIFECYCLE_META: Readonly<
  Record<LifecycleState, { readonly short: string; readonly label: string; readonly colorClass: string }>
> = Object.freeze({
  PREDICTED_EARLY: {
    short: 'Predicted Early',
    label: 'Predicted Early (Pre-VIT)',
    colorClass: 'text-amber-700 dark:text-amber-400',
  },
  ACTIVE_VIT: {
    short: 'Active VIT',
    label: 'Active ServiceNow VIT',
    colorClass: 'text-rose-700 dark:text-rose-400',
  },
  BUILD_DRIFT: {
    short: 'Build Drift',
    label: 'Build Drift Detected',
    colorClass: 'text-violet-700 dark:text-violet-400',
  },
  BASE_IMAGE_RISK: {
    short: 'Base Image',
    label: 'Container Base Image Risk',
    colorClass: 'text-blue-700 dark:text-blue-400',
  },
});
