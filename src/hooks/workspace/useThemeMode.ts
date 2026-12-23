import { useCallback, useEffect, useState } from 'react';
import { flushSync } from 'react-dom';
import type { ThemeMode } from '@/src/types/vulnlens';

/** Light/dark theme state, the <html> `.dark` class, and the flicker-free theme switch. */
export function useThemeMode() {
  const [themeMode, setThemeMode] = useState<ThemeMode>('light');

  // Keep <html> .dark class in sync on hydration/imports
  useEffect(() => {
    document.documentElement.classList.toggle('dark', themeMode === 'dark');
  }, [themeMode]);

  // Atomic, flicker-free Light/Dark theme switch using GPU View Transitions when available
  const handleToggleTheme = useCallback(() => {
    const next: ThemeMode = themeMode === 'light' ? 'dark' : 'light';
    const root = document.documentElement;
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const doc = document as Document & {
      startViewTransition?: (updateCallback: () => void) => { finished: Promise<void> };
    };

    const applyAtomicSwap = () => {
      root.classList.add('theme-switching');
      root.classList.toggle('dark', next === 'dark');
      flushSync(() => {
        setThemeMode(next);
      });
      // Force synchronous style flush so every element is at its exact final color
      void window.getComputedStyle(root).backgroundColor;
    };

    if (!prefersReduced && typeof doc.startViewTransition === 'function') {
      try {
        const vt = doc.startViewTransition(applyAtomicSwap);
        void vt.finished.finally(() => {
          root.classList.remove('theme-switching');
        });
        return;
      } catch {
        // Fall through to atomic single-frame swap if View Transition is unavailable
      }
    }

    applyAtomicSwap();
    window.requestAnimationFrame(() => {
      root.classList.remove('theme-switching');
    });
  }, [themeMode]);

  return { themeMode, setThemeMode, handleToggleTheme };
}
