// @vitest-environment jsdom
/**
 * Backdrop preference (Moon / Earth / Mars / Binary): only allowlisted values are accepted, tampered
 * storage falls back to the default, and a valid choice survives a reload.
 */
import { beforeEach, describe, expect, it } from 'vitest';
import { BACKDROPS, DEFAULT_BACKDROP, applyBackdrop, isBackdrop, loadBackdrop, saveBackdrop } from '../../src/ui/backdrop';

const KEY = 'securebox:backdrop';

beforeEach(() => localStorage.clear());

describe('backdrop preference', () => {
  it('offers exactly the four modes', () => {
    expect([...BACKDROPS]).toEqual(['moon', 'earth', 'mars', 'binary']);
  });

  it('defaults to the moon', () => {
    expect(loadBackdrop()).toBe(DEFAULT_BACKDROP);
    expect(DEFAULT_BACKDROP).toBe('moon');
  });

  it.each(BACKDROPS)('round-trips %s', (mode) => {
    saveBackdrop(mode);
    expect(loadBackdrop()).toBe(mode);
  });

  it.each(['jupiter', '', 'MOON', '"><img src=x>', '__proto__'])('ignores tampered value %j', (bad) => {
    localStorage.setItem(KEY, bad);
    expect(loadBackdrop()).toBe(DEFAULT_BACKDROP);
    expect(isBackdrop(bad)).toBe(false);
  });

  it('never stores an invalid value', () => {
    saveBackdrop('pluto' as never);
    expect(localStorage.getItem(KEY)).toBeNull();
  });

  it('themes the page only through an allowlisted data attribute', () => {
    for (const mode of BACKDROPS) {
      applyBackdrop(mode);
      expect(document.documentElement.dataset.backdrop).toBe(mode);
    }
    applyBackdrop('"] body { display:none } [x="' as never);
    expect(document.documentElement.dataset.backdrop).toBe(DEFAULT_BACKDROP);
    expect(document.documentElement.getAttribute('style')).toBeNull();
  });

  it('tints the favicon from the fixed per-mode colour table', () => {
    const link = document.createElement('link');
    link.rel = 'icon';
    document.head.appendChild(link);
    applyBackdrop('mars');
    expect(decodeURIComponent(link.href)).toContain('#ff9669');
    applyBackdrop('<script>' as never);
    expect(decodeURIComponent(link.href)).toContain('#cddeff');
    expect(decodeURIComponent(link.href)).not.toContain('<script>');
    link.remove();
  });
});
