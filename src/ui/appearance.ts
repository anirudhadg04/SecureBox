/**
 * Appearance preferences (theme, accent colour, glass intensity).
 *
 * Security model:
 *  - Every value is checked against a fixed allowlist before use. Anything else (tampered
 *    localStorage, unexpected types, prototype keys) falls back to the default.
 *  - Values are only ever applied as `data-*` attribute tokens on <html>; all styling lives in the
 *    static stylesheet. Nothing is written into a style attribute, a <style> element or a CSS
 *    custom property, so no CSS injection path exists and the CSP (`style-src 'self'`) is unchanged.
 *  - The stored record holds no personal or session data; it is a device-local display preference.
 */

export const THEMES = ['purple', 'dark', 'light', 'ocean'] as const;
export const ACCENTS = ['violet', 'blue', 'cyan', 'pink', 'orange'] as const;
export const GLASS_MIN = 1;
export const GLASS_MAX = 5;

export type Theme = (typeof THEMES)[number];
export type Accent = (typeof ACCENTS)[number];

export interface Appearance {
  theme: Theme;
  accent: Accent;
  glass: number;
}

/** The accent each theme ships with; picking a theme resets the accent to this. */
export const THEME_DEFAULT_ACCENT: Readonly<Record<Theme, Accent>> = Object.freeze({
  purple: 'violet',
  dark: 'violet',
  light: 'violet',
  ocean: 'cyan',
});

export const DEFAULT_APPEARANCE: Readonly<Appearance> = Object.freeze({
  theme: 'purple',
  accent: 'violet',
  glass: 3,
});

const STORAGE_KEY = 'securebox:appearance';
const MAX_STORED_LENGTH = 256;

export const isTheme = (v: unknown): v is Theme =>
  typeof v === 'string' && (THEMES as readonly string[]).includes(v);

export const isAccent = (v: unknown): v is Accent =>
  typeof v === 'string' && (ACCENTS as readonly string[]).includes(v);

export const isGlass = (v: unknown): v is number =>
  typeof v === 'number' && Number.isInteger(v) && v >= GLASS_MIN && v <= GLASS_MAX;

/** Coerces arbitrary input into a valid Appearance, field by field. */
export function sanitizeAppearance(input: unknown): Appearance {
  const src = input !== null && typeof input === 'object' ? (input as Record<string, unknown>) : {};
  const own = (key: string) => (Object.prototype.hasOwnProperty.call(src, key) ? src[key] : undefined);
  const theme = own('theme');
  const accent = own('accent');
  const glass = own('glass');
  return {
    theme: isTheme(theme) ? theme : DEFAULT_APPEARANCE.theme,
    accent: isAccent(accent) ? accent : DEFAULT_APPEARANCE.accent,
    glass: isGlass(glass) ? glass : DEFAULT_APPEARANCE.glass,
  };
}

export function loadAppearance(): Appearance {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw || raw.length > MAX_STORED_LENGTH) return { ...DEFAULT_APPEARANCE };
    return sanitizeAppearance(JSON.parse(raw));
  } catch {
    return { ...DEFAULT_APPEARANCE };
  }
}

export function saveAppearance(value: Appearance): void {
  const clean = sanitizeAppearance(value);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(clean));
  } catch {
    // Storage unavailable (private mode, quota): the choice still applies for this page view.
  }
}

/** Applies a (re-validated) appearance to the document root as data attributes only. */
export function applyAppearance(value: Appearance, root: HTMLElement = document.documentElement): void {
  const clean = sanitizeAppearance(value);
  root.dataset.theme = clean.theme;
  root.dataset.accent = clean.accent;
  root.dataset.glass = String(clean.glass);
}
