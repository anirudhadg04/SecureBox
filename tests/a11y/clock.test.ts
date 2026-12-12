// @vitest-environment jsdom
/**
 * The top-bar clock must advance on its own: it ticks on each minute boundary and re-syncs when the
 * tab becomes visible again (background tabs throttle timers), without needing a page reload.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import { SessionPill } from '../../src/ui/components/common/SessionPill';

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

let container: HTMLDivElement;
let root: Root;

const shownTime = () => container.querySelector('time')!.getAttribute('dateTime')!;

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date(2026, 11, 13, 9, 41, 50));
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.useRealTimers();
});

describe('SessionPill clock', () => {
  it('advances at the next minute boundary without a reload', () => {
    act(() => root.render(React.createElement(SessionPill, { signedIn: true })));
    expect(new Date(shownTime()).getMinutes()).toBe(41);

    act(() => vi.advanceTimersByTime(10_100));
    expect(new Date(shownTime()).getMinutes()).toBe(42);

    act(() => vi.advanceTimersByTime(60_000));
    expect(new Date(shownTime()).getMinutes()).toBe(43);
  });

  it('re-syncs immediately when the tab becomes visible again', () => {
    act(() => root.render(React.createElement(SessionPill, { signedIn: false })));
    // Simulate a long throttled/suspended period: the clock jumps without timers firing.
    vi.setSystemTime(new Date(2026, 11, 13, 11, 5, 0));
    act(() => {
      document.dispatchEvent(new Event('visibilitychange'));
    });
    const shown = new Date(shownTime());
    expect(shown.getHours()).toBe(11);
    expect(shown.getMinutes()).toBe(5);
  });
});
