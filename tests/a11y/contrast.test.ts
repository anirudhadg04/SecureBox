/**
 * Stage 4: WCAG 2.1 AA colour contrast (1.4.3 text >= 4.5:1, 1.4.11 focus indicator >= 3:1),
 * computed from the real design tokens in src/index.css. The theme is dark with light text, so
 * semi-transparent backgrounds are composited over the lightest page tone (the brightest dot of
 * the dimmed backdrop planet), which is the worst case.
 */
import { describe, expect, it } from 'vitest';
import fs from 'fs';
import path from 'path';

const css = fs.readFileSync(path.resolve(__dirname, '../../src/index.css'), 'utf8');
const rootBlock = /:root\s*{([\s\S]*?)\n}/.exec(css)![1];
const tokens = new Map<string, string>();
for (const m of rootBlock.matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) tokens.set(m[1], m[2].trim());

type RGB = [number, number, number];

function token(name: string): string {
  let v = tokens.get(name);
  if (!v) throw new Error(`Missing token ${name}`);
  const ref = /^var\((--[\w-]+)\)$/.exec(v);
  if (ref) v = token(ref[1]);
  return v;
}

function parseColor(value: string, over: RGB): RGB {
  const hex = /^#([0-9a-f]{6})$/i.exec(value);
  if (hex) return [0, 2, 4].map((i) => parseInt(hex[1].slice(i, i + 2), 16)) as RGB;
  const rgba = /^rgba?\(([^)]+)\)$/i.exec(value);
  if (rgba) {
    const [r, g, b, a = 1] = rgba[1].split(',').map((x) => Number(x.trim()));
    return [r, g, b].map((c, i) => Math.round(c * a + over[i] * (1 - a))) as RGB;
  }
  throw new Error(`Unsupported colour ${value}`);
}

const luminance = ([r, g, b]: RGB) => {
  const f = (c: number) => ((c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
};
const ratio = (a: RGB, b: RGB) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

// Worst-case backdrop: the lit face of the Moon behind a frosted pane. Panes blur the dot field, so
// what sits behind text is its local average: ~70% dot coverage of a near-white dot at 62% opacity,
// plus the corona glow (#70747c). Every text element sits on a glass surface (sidebar, panels, top
// bar pills, footer pill), so text is checked against those surfaces composited over this tone.
const PAGE: RGB = [0x70, 0x74, 0x7c];
const WHITE: RGB = [255, 255, 255];
const bg = (name: string) => parseColor(token(name), PAGE);

const backgrounds: Record<string, RGB> = {
  'surface-solid': bg('--sb-surface-solid'),
  surface: bg('--sb-surface'),
  'app-bg': bg('--sb-app-bg'),
  'surface-subtle': bg('--sb-surface-subtle'),
};

describe('Stage 4: colour contrast of design tokens (WCAG 2.1 AA)', () => {
  it.each(['--sb-text', '--sb-text-secondary', '--sb-text-muted', '--sb-primary'])(
    '%s is >= 4.5:1 on every app background',
    (name) => {
      const fg = parseColor(token(name), WHITE);
      for (const [bgName, bgRgb] of Object.entries(backgrounds)) {
        expect(ratio(fg, bgRgb), `${name} on ${bgName}`).toBeGreaterThanOrEqual(4.5);
      }
    }
  );

  it.each([
    ['--btn-primary-text', '--btn-primary-bg'],
    ['--btn-primary-text', '--btn-primary-hover'],
    ['--btn-primary-text', '--btn-primary-active'],
    ['--btn-secondary-text', '--btn-secondary-bg'],
    ['--state-success-text', '--state-success-bg'],
    ['--state-error-text', '--state-error-bg'],
    ['--state-warning-text', '--state-warning-bg'],
    ['--state-info-text', '--state-info-bg'],
    ['--tag-low-text', '--tag-low-bg'],
    ['--tag-medium-text', '--tag-medium-bg'],
    ['--tag-high-text', '--tag-high-bg'],
  ])('%s on %s is >= 4.5:1', (fgName, bgName) => {
    const background = bg(bgName);
    expect(ratio(parseColor(token(fgName), background), background)).toBeGreaterThanOrEqual(4.5);
  });

  it('focus ring is >= 3:1 against every background (non-text contrast)', () => {
    const ring = parseColor(token('--sb-border-focus'), WHITE);
    for (const [bgName, bgRgb] of Object.entries(backgrounds)) {
      expect(ratio(ring, bgRgb), `focus ring on ${bgName}`).toBeGreaterThanOrEqual(3);
    }
  });

  it('component aliases resolve to defined tokens', () => {
    for (const alias of ['--text-secondary', '--text-muted', '--border-focus']) {
      expect(() => token(alias)).not.toThrow();
    }
  });
});
