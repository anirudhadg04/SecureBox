/**
 * WCAG 2.1 AA colour contrast for every UI theme x accent combination (see contrast.test.ts for the
 * default theme). Tokens are resolved the way the cascade does it: base :root, then the accent
 * block, then the theme block, then the theme+accent block.
 */
import { describe, expect, it } from 'vitest';
import fs from 'fs';
import path from 'path';
import { ACCENTS, THEMES } from '../../src/ui/appearance';

const css = fs.readFileSync(path.resolve(__dirname, '../../src/index.css'), 'utf8').replace(/\r\n/g, '\n');

function block(selector: string): Map<string, string> {
  const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const out = new Map<string, string>();
  for (const m of css.matchAll(new RegExp(`(?:^|\\n)${esc}\\s*{([^}]*)}`, 'g'))) {
    for (const d of m[1].matchAll(/(--[\w-]+)\s*:\s*([^;]+);/g)) out.set(d[1], d[2].trim());
  }
  return out;
}

const base = block(':root');

function tokensFor(theme: string, accent: string): Map<string, string> {
  return new Map([
    ...base,
    ...block(`[data-accent="${accent}"]`),
    ...block(`[data-theme="${theme}"]`),
    ...block(`[data-theme="${theme}"][data-accent="${accent}"]`),
  ]);
}

type RGB = [number, number, number];

function resolve(tokens: Map<string, string>, name: string): string {
  let v = tokens.get(name);
  if (!v) throw new Error(`Missing token ${name}`);
  const ref = /^var\((--[\w-]+)\)$/.exec(v);
  if (ref) v = resolve(tokens, ref[1]);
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

// Worst-case page tone per theme: the lightest for dark themes, the darkest for the light theme.
const PAGE: Record<string, RGB> = {
  purple: [0x2a, 0x24, 0x58],
  dark: [0x1c, 0x1e, 0x2a],
  ocean: [0x0b, 0x3a, 0x4e],
  light: [0xd4, 0xd4, 0xf0],
};

describe.each(THEMES.flatMap((t) => ACCENTS.map((a) => [t, a] as const)))('theme %s / accent %s', (theme, accent) => {
  const tokens = tokensFor(theme, accent);
  const page = PAGE[theme];
  const bg = (name: string) => parseColor(resolve(tokens, name), page);
  const backgrounds: Record<string, RGB> = {
    page,
    'surface-solid': bg('--sb-surface-solid'),
    surface: bg('--sb-surface'),
    'app-bg': bg('--sb-app-bg'),
    'surface-subtle': bg('--sb-surface-subtle'),
  };

  it('text tokens are >= 4.5:1 on every surface', () => {
    for (const name of ['--sb-text', '--sb-text-secondary', '--sb-text-muted', '--sb-primary']) {
      const fg = parseColor(resolve(tokens, name), page);
      for (const [bgName, rgb] of Object.entries(backgrounds)) {
        expect(ratio(fg, rgb), `${name} on ${bgName}`).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it('button, state and tag pairs are >= 4.5:1', () => {
    const pairs = [
      ['--btn-primary-text', '--btn-primary-bg'],
      ['--btn-primary-text', '--btn-primary-hover'],
      ['--btn-primary-text', '--btn-primary-active'],
      ['--btn-primary-text', '--btn-a'],
      ['--btn-primary-text', '--btn-b'],
      ['--btn-primary-text', '--btn-c'],
      ['--btn-secondary-text', '--btn-secondary-bg'],
      ['--state-success-text', '--state-success-bg'],
      ['--state-error-text', '--state-error-bg'],
      ['--state-warning-text', '--state-warning-bg'],
      ['--state-info-text', '--state-info-bg'],
      ['--tag-low-text', '--tag-low-bg'],
      ['--tag-medium-text', '--tag-medium-bg'],
      ['--tag-high-text', '--tag-high-bg'],
    ];
    for (const [fg, b] of pairs) {
      const background = bg(b);
      expect(ratio(parseColor(resolve(tokens, fg), background), background), `${fg} on ${b}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it('accent ink is >= 4.5:1 on the page', () => {
    expect(ratio(parseColor(resolve(tokens, '--acc-ink'), page), page)).toBeGreaterThanOrEqual(4.5);
  });

  it('focus ring is >= 3:1 on every surface', () => {
    const ring = parseColor(resolve(tokens, '--sb-border-focus'), page);
    for (const [bgName, rgb] of Object.entries(backgrounds)) {
      expect(ratio(ring, rgb), `focus ring on ${bgName}`).toBeGreaterThanOrEqual(3);
    }
  });
});
