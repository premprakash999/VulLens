import { useCallback, useState } from 'react';
import type { SetBannerMessage } from '@/src/hooks/workspace/types';
import type { CorrelatedFinding } from '@/src/types/vulnlens';

/** Shows a desktop notification for findings at/above the CVSS threshold or on CISA KEV. */
export function maybeSendBrowserNotification(
  correlated: CorrelatedFinding[],
  threshold: number,
  enabled: boolean
): void {
  if (!enabled || typeof window === 'undefined' || !('Notification' in window)) return;
  if (Notification.permission !== 'granted') return;
  const highRisk = correlated.filter((f) => f.cvssScore >= threshold || Boolean(f.kevEntry));
  if (highRisk.length === 0) return;
  const top = [...highRisk].sort((a, b) => b.cvssScore - a.cvssScore)[0];
  try {
    new Notification(
      `VulnLens Alert: ${highRisk.length} finding(s) >= CVSS ${threshold.toFixed(1)}`,
      {
        body: `Top risk: ${top.cveId} (${top.cvssScore.toFixed(1)}) in ${top.packageName}. Open Overview & Alerts to export the summary report.`,
      }
    );
  } catch {
    // Ignore browser notification restrictions in embedded iframes
  }
}

/** Desktop-alert opt-in state and the permission flow behind the toggle. */
export function useBrowserNotifications(
  alertCvssThreshold: number,
  setBannerMessage: SetBannerMessage
) {
  const [browserNotificationsEnabled, setBrowserNotificationsEnabled] = useState<boolean>(false);

  const handleToggleBrowserNotifications = useCallback(async () => {
    if (browserNotificationsEnabled) {
      setBrowserNotificationsEnabled(false);
      setBannerMessage({ tone: 'info', text: 'Local browser desktop alerts turned off.' });
      return;
    }

    if (typeof window === 'undefined' || !('Notification' in window)) {
      setBannerMessage({
        tone: 'warning',
        text: 'This browser context does not support desktop notifications. Use Summary Report (.md) or Email Draft instead.',
      });
      return;
    }

    if (Notification.permission === 'granted') {
      setBrowserNotificationsEnabled(true);
      setBannerMessage({
        tone: 'success',
        text: `Local browser alerts enabled for CVSS >= ${alertCvssThreshold.toFixed(1)} findings.`,
      });
      return;
    }

    if (Notification.permission === 'denied') {
      setBannerMessage({
        tone: 'warning',
        text: 'Browser notifications are blocked in site settings. Use Email Draft or Summary Report (.md).',
      });
      return;
    }

    try {
      const perm = await Notification.requestPermission();
      if (perm === 'granted') {
        setBrowserNotificationsEnabled(true);
        setBannerMessage({
          tone: 'success',
          text: `Local browser alerts enabled for CVSS >= ${alertCvssThreshold.toFixed(1)} findings.`,
        });
      } else {
        setBannerMessage({
          tone: 'info',
          text: 'Browser notification permission was not granted. Summary Report & Email Draft remain ready.',
        });
      }
    } catch {
      setBannerMessage({
        tone: 'warning',
        text: 'Browser notifications are unavailable in this embedded preview frame. Use Summary Report (.md) or Email Draft.',
      });
    }
  }, [alertCvssThreshold, browserNotificationsEnabled, setBannerMessage]);

  return {
    browserNotificationsEnabled,
    setBrowserNotificationsEnabled,
    handleToggleBrowserNotifications,
  };
}
