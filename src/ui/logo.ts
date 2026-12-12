/**
 * SecureBox mark: a padlock whose body is an isometric cube (the "box") with a keyhole at its
 * corner. One geometry feeds both the in-app <SecureBoxLogo> and the themed favicon.
 */
import type { Backdrop } from './backdrop';

export const LOGO_VIEWBOX = '0 0 64 64';

/** Shackle: a thick rounded arch whose legs tuck behind the cube. */
export const LOGO_SHACKLE = 'M20 31 V19 a12 12 0 0 1 24 0 V31';
/** Outer cube silhouette (pointy-top hexagon). */
export const LOGO_BODY = 'M32 23 L48.5 32.5 V51.5 L32 61 L15.5 51.5 V32.5 Z';
/** Inner cube edges: the inset outline plus the two top-face edges meeting at the keyhole. */
export const LOGO_EDGES = 'M32 28.5 L43.8 35.3 V48.7 L32 55.5 L20.2 48.7 V35.3 Z M20.2 35.3 L27.5 39.6 M43.8 35.3 L36.5 39.6';
/** Keyhole: round head and tapered slot running down the cube's front edge. */
export const LOGO_KEYHOLE = 'M32 38.3 A3.2 3.2 0 0 1 33.6 44.27 L34.4 53.5 H29.6 L30.4 44.27 A3.2 3.2 0 0 1 32 38.3 Z';
export const LOGO_KEYHOLE_RING = { cx: 32, cy: 41.5, r: 5.2 };

/** Theme colour of the mark per mode (mirrors --theme-rgb in index.css). */
export const LOGO_COLORS: Record<Backdrop, string> = {
  moon: '#cddeff',
  earth: '#5fb4ff',
  mars: '#ff9669',
  binary: '#5fffaf',
};

const INK = '#0a0d14';

/** Standalone SVG markup for the favicon. Colours come only from the fixed table above. */
export function logoSvg(color: string): string {
  const { cx, cy, r } = LOGO_KEYHOLE_RING;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${LOGO_VIEWBOX}">` +
    `<path d="${LOGO_SHACKLE}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round"/>` +
    `<path d="${LOGO_BODY}" fill="${color}" stroke="${color}" stroke-width="4" stroke-linejoin="round"/>` +
    `<path d="${LOGO_EDGES}" fill="none" stroke="${INK}" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round"/>` +
    `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${color}" stroke="${INK}" stroke-width="2.4"/>` +
    `<path d="${LOGO_KEYHOLE}" fill="${INK}"/>` +
    `</svg>`
  );
}

export const logoDataUri = (color: string): string => `data:image/svg+xml,${encodeURIComponent(logoSvg(color))}`;
