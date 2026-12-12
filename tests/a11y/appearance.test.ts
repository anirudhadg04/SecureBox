// @vitest-environment jsdom
/**
 * UI appearance options (theme, accent, glass intensity): only allowlisted tokens can reach the
 * DOM, tampered storage falls back to defaults, nothing is written as inline CSS, and the
 * options dialog is keyboard accessible with axe-clean markup.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import axe from 'axe-core';
import {
  ACCENTS,
  DEFAULT_APPEARANCE,
  THEMES,
  applyAppearance,
  loadAppearance,
  sanitizeAppearance,
  saveAppearance,
} from '../../src/ui/appearance';
import { AppearanceModal } from '../../src/ui/components/AppearanceModal';

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const KEY = 'securebox:appearance';
const html = () => document.documentElement;

beforeEach(() => {
  localStorage.clear();
  delete html().dataset.theme;
  delete html().dataset.accent;
  delete html().dataset.glass;
  html().removeAttribute('style');
});

describe('appearance: allowlist validation', () => {
  it('accepts every allowlisted combination', () => {
    for (const theme of THEMES) {
      for (const accent of ACCENTS) {
        for (const glass of [1, 2, 3, 4, 5]) {
          expect(sanitizeAppearance({ theme, accent, glass })).toEqual({ theme, accent, glass });
        }
      }
    }
  });

  it.each([
    ['CSS injection in theme', { theme: 'light"] body{display:none} [x="', accent: 'blue', glass: 3 }],
    ['url() payload in accent', { theme: 'dark', accent: 'url(https://evil.example/x)', glass: 3 }],
    ['expression in accent', { theme: 'dark', accent: 'red;background:url(//evil)', glass: 3 }],
    ['non-integer glass', { theme: 'dark', accent: 'blue', glass: 2.5 }],
    ['out-of-range glass', { theme: 'dark', accent: 'blue', glass: 999 }],
    ['string glass', { theme: 'dark', accent: 'blue', glass: '3' }],
    ['prototype key', { theme: 'constructor', accent: '__proto__', glass: 3 }],
  ])('rejects %s field by field', (_label, input) => {
    const out = sanitizeAppearance(input);
    expect(THEMES).toContain(out.theme);
    expect(ACCENTS).toContain(out.accent);
    expect(Number.isInteger(out.glass) && out.glass >= 1 && out.glass <= 5).toBe(true);
  });

  it('ignores inherited (prototype-polluted) fields', () => {
    const proto = { theme: 'light', accent: 'pink', glass: 5 };
    expect(sanitizeAppearance(Object.create(proto))).toEqual(DEFAULT_APPEARANCE);
  });

  it.each([null, undefined, 42, 'light', [], () => 0])('non-object input %# gives defaults', (input) => {
    expect(sanitizeAppearance(input)).toEqual(DEFAULT_APPEARANCE);
  });
});

describe('appearance: storage', () => {
  it('round-trips a valid choice', () => {
    saveAppearance({ theme: 'ocean', accent: 'cyan', glass: 4 });
    expect(loadAppearance()).toEqual({ theme: 'ocean', accent: 'cyan', glass: 4 });
  });

  it.each([
    'not json',
    '{"theme":"<img src=x onerror=alert(1)>","accent":"blue","glass":2}',
    JSON.stringify({ theme: 'light', pad: 'x'.repeat(1000) }),
  ])('falls back safely on tampered storage %#', (raw) => {
    localStorage.setItem(KEY, raw);
    const out = loadAppearance();
    expect(THEMES).toContain(out.theme);
    expect(ACCENTS).toContain(out.accent);
  });

  it('never persists unvalidated values', () => {
    saveAppearance({ theme: 'evil', accent: 'evil', glass: -1 } as any);
    expect(JSON.parse(localStorage.getItem(KEY)!)).toEqual(DEFAULT_APPEARANCE);
  });
});

describe('appearance: DOM application', () => {
  it('sets only data-* tokens and never inline styles', () => {
    applyAppearance({ theme: 'light', accent: 'orange', glass: 5 });
    expect(html().dataset.theme).toBe('light');
    expect(html().dataset.accent).toBe('orange');
    expect(html().dataset.glass).toBe('5');
    expect(html().getAttribute('style')).toBeNull();
    expect(document.querySelectorAll('style').length).toBe(0);
  });

  it('applies defaults instead of a malicious token', () => {
    applyAppearance({ theme: 'x"]{}*{display:none}', accent: 'blue', glass: 3 } as any);
    expect(html().dataset.theme).toBe(DEFAULT_APPEARANCE.theme);
  });
});

describe('appearance: options dialog', () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
  });

  const render = (onApply = (_: unknown) => {}, onClose = () => {}) =>
    act(() => {
      root.render(
        React.createElement(AppearanceModal, { current: DEFAULT_APPEARANCE, onApply, onClose })
      );
    });

  it('has no axe violations', async () => {
    render();
    const results = await axe.run(container, { rules: { 'color-contrast': { enabled: false } } });
    expect(results.violations.map((v) => v.id)).toEqual([]);
  });

  it('previews live, then Cancel restores the saved appearance', () => {
    let closed = false;
    render(undefined, () => { closed = true; });
    const light = container.querySelector<HTMLInputElement>('input[name="sb-theme"][value="light"]')!;
    act(() => light.click());
    expect(html().dataset.theme).toBe('light');
    const cancel = Array.from(container.querySelectorAll('button')).find((b) => b.textContent === 'Cancel')!;
    act(() => cancel.click());
    expect(html().dataset.theme).toBe(DEFAULT_APPEARANCE.theme);
    expect(closed).toBe(true);
  });

  it('Apply hands back a validated value and picking a theme resets its accent', () => {
    let applied: unknown = null;
    render((v) => { applied = v; });
    act(() => container.querySelector<HTMLInputElement>('input[name="sb-theme"][value="ocean"]')!.click());
    const apply = Array.from(container.querySelectorAll('button')).find((b) => b.textContent?.includes('Apply'))!;
    act(() => apply.click());
    expect(applied).toEqual({ theme: 'ocean', accent: 'cyan', glass: 3 });
  });

  it('Escape cancels the preview', () => {
    render();
    act(() => container.querySelector<HTMLInputElement>('input[name="sb-accent"][value="pink"]')!.click());
    expect(html().dataset.accent).toBe('pink');
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(html().dataset.accent).toBe(DEFAULT_APPEARANCE.accent);
  });
});
