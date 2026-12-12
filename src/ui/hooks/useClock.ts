import { useEffect, useState } from 'react';

/**
 * Current time, re-rendered exactly on each minute boundary.
 *
 * A plain setInterval drifts and is throttled (or paused) in background tabs, so the clock could
 * look frozen until a reload. Here each tick is scheduled for the next whole minute, and the time
 * is re-read immediately whenever the tab becomes visible or the window regains focus (e.g. after
 * sleep/resume).
 */
export function useClock(): Date {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    let timer: number | undefined;

    const schedule = () => {
      window.clearTimeout(timer);
      const current = new Date();
      setNow(current);
      const msToNextMinute = 60_000 - (current.getSeconds() * 1000 + current.getMilliseconds());
      timer = window.setTimeout(schedule, msToNextMinute + 50);
    };

    const onVisible = () => {
      if (document.visibilityState === 'visible') schedule();
    };

    schedule();
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', schedule);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', schedule);
    };
  }, []);

  return now;
}
