import React, { useEffect, useRef } from 'react';
import type { Backdrop } from '../../backdrop';

/**
 * A lit sphere rendered as a halftone dot field for the page backdrop: the Moon, Earth, Mars, or a
 * globe made of binary digits.
 *
 * Performance: it is painted ONCE into a canvas (again only when the mode or its box size changes),
 * with no animation loop, no WebGL and no per-frame work. It lives in a fixed layer, so scrolling
 * just composites the finished bitmap. If canvas is unavailable (very old browsers, test DOMs)
 * nothing is drawn and the layout is unaffected.
 *
 * Every surface is procedural and seeded, so it renders identically on every machine.
 */

type RGB = readonly [number, number, number];

/** Small deterministic PRNG (mulberry32). */
function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface Crater {
  x: number;
  y: number;
  r: number;
  depth: number;
}

function makeCraters(seed: number, count: number, scale: number): Crater[] {
  const rand = prng(seed);
  const out: Crater[] = [];
  for (let i = 0; i < count; i++) {
    const big = i < 5;
    out.push({
      x: rand() * 1.8 - 0.9,
      y: rand() * 1.8 - 0.9,
      r: (big ? 0.12 + rand() * 0.12 : 0.03 + rand() * 0.06) * scale,
      depth: big ? 0.35 + rand() * 0.2 : 0.45 + rand() * 0.35,
    });
  }
  return out;
}

const MOON_CRATERS = makeCraters(0x5ecb0c5, 26, 1);
const MARS_CRATERS = makeCraters(0x3a75, 14, 0.7);

function blobField(x: number, y: number, blobs: ReadonlyArray<readonly [number, number, number]>, k: number): number {
  let v = 0;
  for (const [bx, by, br] of blobs) {
    const d = Math.hypot(x - bx, y - by) / br;
    if (d < 1) v = Math.max(v, (1 - d * d) * k);
  }
  return v;
}

function applyCraters(b: number, nx: number, ny: number, craters: Crater[]): number {
  for (const c of craters) {
    const d = Math.hypot(nx - c.x, ny - c.y) / c.r;
    if (d < 1) b *= 1 - c.depth * (1 - d * d);
    else if (d < 1.3) b = Math.min(1, b * (1 + 0.9 * (1.3 - d) * c.depth));
  }
  return b;
}

/** Cheap smooth pseudo-noise on the sphere surface (sum of a few sines). */
function waves(x: number, y: number, z: number, f: number, seed: number): number {
  return (
    Math.sin(x * f * 1.7 + seed) * Math.cos(y * f * 1.3 - seed * 0.7) +
    0.6 * Math.sin((y + z) * f * 2.3 + seed * 1.9) +
    0.4 * Math.cos((x - z) * f * 3.1 - seed * 0.4)
  );
}

interface Sample {
  /** 0..1 brightness after lighting. */
  b: number;
  color: RGB;
}

const PHOSPHOR: RGB = [228, 238, 255];
const MATRIX: RGB = [120, 255, 185];
const OCEAN: RGB = [92, 150, 245];
const LAND: RGB = [150, 228, 176];
const ICE: RGB = [236, 246, 255];
const MARS: RGB = [255, 146, 104];
const MARS_DARK: RGB = [214, 104, 72];

function surface(mode: Backdrop, nx: number, ny: number, nz: number, lit: number): Sample {
  switch (mode) {
    case 'earth': {
      const land = waves(nx, ny, nz, 2.4, 1.3) + 0.35 * waves(nx, ny, nz, 5.5, 4.1);
      const cloud = waves(nx, ny, nz, 6.5, 8.2);
      if (Math.abs(ny) > 0.86) return { b: lit, color: ICE };
      // Thin cloud streaks: only the highest ridges of a finer field, and only some rows.
      if (cloud > 1.5 && Math.sin(ny * 60) > 0) return { b: Math.min(1, lit * 0.95), color: ICE };
      if (land > 0.55) return { b: lit * (0.85 + 0.1 * Math.sin(nx * 30)), color: LAND };
      return { b: lit * 0.62, color: OCEAN };
    }
    case 'mars': {
      if (ny < -0.82 && nx > -0.5) return { b: lit, color: ICE };
      const dark = waves(nx, ny, nz, 2.1, 7.7) > 0.75;
      let b = lit * (dark ? 0.62 : 1);
      b *= 1 - blobField(nx, ny, [[0.05, 0.15, 0.55]], 0.18);
      b = applyCraters(b, nx, ny, MARS_CRATERS);
      return { b, color: dark ? MARS_DARK : MARS };
    }
    case 'binary':
      return { b: lit * (0.8 + 0.2 * waves(nx, ny, nz, 3, 2.2)), color: MATRIX };
    case 'moon':
    default: {
      let b = lit;
      b *= 1 - blobField(nx, ny, [[-0.25, 0.1, 0.42], [0.22, -0.28, 0.3], [0.35, 0.38, 0.26], [-0.5, -0.45, 0.22]], 0.5);
      b += 0.06 * Math.sin(nx * 9.1 + ny * 4.3) * Math.cos(ny * 7.7 - nx * 2.9) * lit;
      b = applyCraters(b, nx, ny, MOON_CRATERS);
      return { b, color: PHOSPHOR };
    }
  }
}

function rgb(c: RGB): string {
  return `rgb(${c[0]}, ${c[1]}, ${c[2]})`;
}

function draw(canvas: HTMLCanvasElement, mode: Backdrop): void {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const cssSize = canvas.clientWidth;
  if (cssSize <= 0) return;
  // The backdrop is large and dimmed, so 1.5x density is plenty and keeps the bitmap small.
  const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
  const size = Math.round(cssSize * dpr);
  if (canvas.width !== size) canvas.width = size;
  if (canvas.height !== size) canvas.height = size;
  ctx.clearRect(0, 0, size, size);

  const R = size / 2 - 2 * dpr;
  const cx = size / 2;
  const cy = size / 2;
  const binary = mode === 'binary';
  const step = (binary ? Math.max(9, Math.min(13, cssSize / 60)) : Math.max(4.5, Math.min(7.5, cssSize / 110))) * dpr;
  const maxDot = step * (binary ? 0.34 : 0.42);

  // Light from above and a little to the left, so the cap that rises into view is lit.
  const L = [-0.3, -0.6, 0.75];
  const ll = Math.hypot(L[0], L[1], L[2]);
  const lx = L[0] / ll;
  const ly = L[1] / ll;
  const lz = L[2] / ll;

  const digits = prng(0xb1a7);
  if (binary) {
    ctx.font = `600 ${Math.round(step * 0.95)}px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
  }

  let currentColor = '';
  for (let py = cy - R; py <= cy + R; py += step) {
    for (let px = cx - R; px <= cx + R; px += step) {
      const nx = (px - cx) / R;
      const ny = (py - cy) / R;
      const rr = nx * nx + ny * ny;
      if (rr > 1) continue;
      const nz = Math.sqrt(1 - rr);

      const ndl = nx * lx + ny * ly + nz * lz;
      const lit = 0.08 + 0.92 * Math.max(0, ndl);
      const sample = surface(mode, nx, ny, nz, lit);
      let b = sample.b;
      // Specular highlight: reflection of the light toward the viewer (Blinn-Phong half vector).
      const hz = lz + 1;
      const hl = Math.hypot(lx, ly, hz);
      const spec = Math.pow(Math.max(0, (nx * lx + ny * ly + nz * hz) / hl), 28);
      b += (mode === 'binary' ? 0.25 : 0.6) * spec;
      // Limb: thin bright rim, as if backlit.
      if (rr > 0.94) b = Math.max(b, (rr - 0.94) * 9);
      b = Math.min(1, Math.max(0, b));
      if (b < 0.05) continue;

      const color = rgb(sample.color);
      if (color !== currentColor) {
        ctx.fillStyle = color;
        currentColor = color;
      }
      const tone = Math.pow(b, 1.4);
      ctx.globalAlpha = 0.18 + 0.82 * tone;

      if (binary) {
        ctx.fillText(digits() < 0.5 ? '0' : '1', px, py);
      } else {
        // Halftone: square "pixels" read as a dot-matrix display, with clear gaps between them.
        const r = Math.max(0.45 * dpr, maxDot * (0.3 + 0.7 * tone));
        ctx.fillRect(px - r, py - r, r * 2, r * 2);
      }
    }
  }

  // Faint outline of the full disc.
  ctx.globalAlpha = 0.35;
  ctx.strokeStyle = rgb(mode === 'mars' ? MARS : mode === 'earth' ? OCEAN : mode === 'binary' ? MATRIX : PHOSPHOR);
  ctx.lineWidth = Math.max(1, dpr);
  ctx.beginPath();
  ctx.arc(cx, cy, R + 0.5 * dpr, 0, Math.PI * 2);
  ctx.stroke();
  ctx.globalAlpha = 1;
}

export const HalftoneSphere: React.FC<{ mode: Backdrop; className?: string }> = ({ mode, className }) => {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const paint = () => {
      try {
        draw(canvas, mode);
      } catch {
        /* decorative only */
      }
    };
    paint();

    if (typeof ResizeObserver === 'undefined') return;
    let lastWidth = canvas.clientWidth;
    let frame = 0;
    const observer = new ResizeObserver(() => {
      const w = canvas.clientWidth;
      if (w === lastWidth) return;
      lastWidth = w;
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(paint);
    });
    observer.observe(canvas);
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
    };
  }, [mode]);

  return <canvas ref={ref} className={className} aria-hidden="true" />;
};
