/**
 * Background scene ("backdrop") preference: which body is drawn in the night sky behind the UI.
 *
 * The value is checked against a fixed allowlist before use; anything else (tampered storage,
 * unexpected types) falls back to the default. It is a device-local display preference only.
 */

import { LOGO_COLORS, logoDataUri } from './logo';

export const BACKDROPS = ['moon', 'earth', 'mars', 'binary'] as const;
export type Backdrop = (typeof BACKDROPS)[number];

export const DEFAULT_BACKDROP: Backdrop = 'moon';

const STORAGE_KEY = 'securebox:backdrop';

export const isBackdrop = (v: unknown): v is Backdrop =>
  typeof v === 'string' && (BACKDROPS as readonly string[]).includes(v);

export function loadBackdrop(): Backdrop {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return isBackdrop(raw) ? raw : DEFAULT_BACKDROP;
  } catch {
    return DEFAULT_BACKDROP;
  }
}

export function saveBackdrop(value: Backdrop): void {
  if (!isBackdrop(value)) return;
  try {
    localStorage.setItem(STORAGE_KEY, value);
  } catch {
    // Storage unavailable (private mode, quota): the choice still applies for this visit.
  }
}

/** Applies a (re-validated) backdrop to the document root as a data attribute only. */
export function applyBackdrop(value: Backdrop, root: HTMLElement = document.documentElement): void {
  const mode = isBackdrop(value) ? value : DEFAULT_BACKDROP;
  root.dataset.backdrop = mode;
  // Tint the favicon to match (colour from a fixed table, never from input).
  const icon = root.ownerDocument.querySelector<HTMLLinkElement>('link[rel="icon"]');
  if (icon) icon.href = logoDataUri(LOGO_COLORS[mode]);
}
