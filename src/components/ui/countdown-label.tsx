import { useEffect, useState } from 'react';
import { formatCountdown } from '@/src/lib/document-service';

interface CountdownLabelProps {
  readonly nextRefreshAt: number | null;
  readonly fallback: string;
  readonly prefix?: string;
  readonly suffix?: string;
}

/**
 * Isolated 1-second countdown leaf component so ticking never re-renders the parent workbench tree.
 */
export function CountdownLabel({
  nextRefreshAt,
  fallback,
  prefix = '',
  suffix = '',
}: CountdownLabelProps) {
  const [remainingSeconds, setRemainingSeconds] = useState<number>(() =>
    nextRefreshAt ? Math.max(0, Math.ceil((nextRefreshAt - Date.now()) / 1000)) : 0
  );

  useEffect(() => {
    if (!nextRefreshAt) return;
    const update = () => {
      setRemainingSeconds(Math.max(0, Math.ceil((nextRefreshAt - Date.now()) / 1000)));
    };
    update();
    const id = window.setInterval(update, 1000);
    return () => window.clearInterval(id);
  }, [nextRefreshAt]);

  if (!nextRefreshAt) return <>{fallback}</>;
  return (
    <>
      {prefix}
      {formatCountdown(remainingSeconds)}
      {suffix}
    </>
  );
}
