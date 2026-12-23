import type { Dispatch, SetStateAction } from 'react';

export type ActiveScreen = 'home' | 'repo' | 'radar' | 'advisor' | 'fixes' | 'settings';

export interface BannerMessage {
  readonly tone: 'info' | 'warning' | 'success';
  readonly text: string;
}

/** Sticky, non-dismissable notice shown while local saving is failing or paused. */
export interface PersistenceIssue {
  readonly kind: 'save-failed' | 'quota' | 'paused';
  readonly text: string;
}

export type SetBannerMessage = Dispatch<SetStateAction<BannerMessage | null>>;
