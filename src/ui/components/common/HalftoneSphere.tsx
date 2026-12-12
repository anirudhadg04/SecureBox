import React, { useEffect, useRef } from 'react';

/**
 * A lit sphere rendered as a halftone dot field ("dot-matrix planet").
 *
 * Performance: it is painted ONCE into a canvas (and again only if its box changes size), with no
 * animation loop, no WebGL and no per-frame work. Painting ~6-10k dots takes a few milliseconds even
 * on low-end hardware; afterwards the browser treats it as a plain bitmap. If canvas is unavailable
 * (very old browsers, test DOMs) nothing is drawn and the layout is unaffected.
 *
 * The surface is procedural and seeded, so it renders identically on every machine.
 */

interface Crater {
  x: number;
  y: number;
  r: number;
  depth: number;
}

/** Small deterministic PRNG (mulberry32) so the surface never changes between visits. */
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

function makeCraters(): Crater[] {
  const rand = prng(0x5ecb0c5);
  const craters: Crater[] = [];
  for (let i = 0; i < 26; i++) {
    const big = i < 5;
    craters.push({
      x: rand() * 1.8 - 0.9,
      y: rand() * 1.8 - 0.9,
      r: big ? 0.12 + rand() * 0.12 : 0.03 + rand() * 0.06,
      depth: big ? 0.35 + rand() * 0.2 : 0.45 + rand() * 0.35,
    });
  }
  return craters;
}

const CRATERS = makeCraters();

/** Broad dark "seas": a few overlapping soft blobs, deterministic. */
function seas(x: number, y: number): number {
  const blobs: Array<[number, number, number]> = [
    [-0.25, 0.1, 0.42],
    [0.22, -0.28, 0.3],
    [0.35, 0.38, 0.26],
    [-0.5, -0.45, 0.22],
  ];
  let v = 0;
  for (const [bx, by, br] of blobs) {
    const d = Math.hypot(x - bx, y - by) / br;
    if (d < 1) v = Math.max(v, (1 - d * d) * 0.5);
  }
  // Fine ripple so large areas don't look flat.
  v += 0.06 * Math.sin(x * 9.1 + y * 4.3) * Math.cos(y * 7.7 - x * 2.9);
  return v;
}

function draw(canvas: HTMLCanvasElement): void {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const cssSize = canvas.clientWidth;
  if (cssSize <= 0) return;
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const size = Math.round(cssSize * dpr);
  if (canvas.width !== size) canvas.width = size;
  if (canvas.height !== size) canvas.height = size;

  ctx.clearRect(0, 0, size, size);

  const R = size / 2 - 2 * dpr;
  const cx = size / 2;
  const cy = size / 2;
  // Dot pitch scales with the sphere so small screens draw fewer dots.
  const step = Math.max(4, Math.min(6.5, cssSize / 72)) * dpr;
  const maxDot = step * 0.34;

  // Light from the upper left, slightly towards the viewer.
  const L = [-0.7, -0.55, 0.45];
  const ll = Math.hypot(L[0], L[1], L[2]);
  const lx = L[0] / ll;
  const ly = L[1] / ll;
  const lz = L[2] / ll;

  ctx.fillStyle = 'rgb(214, 236, 255)';

  for (let py = cy - R; py <= cy + R; py += step) {
    for (let px = cx - R; px <= cx + R; px += step) {
      const nx = (px - cx) / R;
      const ny = (py - cy) / R;
      const rr = nx * nx + ny * ny;
      if (rr > 1) continue;
      const nz = Math.sqrt(1 - rr);

      let b = Math.max(0, nx * lx + ny * ly + nz * lz);
      b = 0.06 + 0.94 * b;

      // Surface: seas darken, craters darken inside and brighten on the rim.
      b *= 1 - seas(nx, ny);
      for (const c of CRATERS) {
        const d = Math.hypot(nx - c.x, ny - c.y) / c.r;
        // Bowl: darker toward the shadowed side, bright lip on the lit side.
        if (d < 1) b *= 1 - c.depth * (1 - d * d);
        else if (d < 1.3) b = Math.min(1, b * (1 + 0.9 * (1.3 - d) * c.depth));
      }

      // Limb: thin bright rim, as if backlit.
      if (rr > 0.94) b = Math.max(b, (rr - 0.94) * 9);

      b = Math.min(1, Math.max(0, b));
      if (b < 0.05) continue;

      // Halftone: dot size and brightness both follow the light; square "pixels" read as a
      // dot-matrix display, with clear gaps between them.
      const tone = Math.pow(b, 1.4);
      const r = Math.max(0.45 * dpr, maxDot * (0.3 + 0.7 * tone));
      ctx.globalAlpha = 0.18 + 0.82 * tone;
      ctx.fillRect(px - r, py - r, r * 2, r * 2);
    }
  }

  // Faint outline of the full disc.
  ctx.globalAlpha = 0.35;
  ctx.strokeStyle = 'rgb(207, 234, 255)';
  ctx.lineWidth = Math.max(1, dpr);
  ctx.beginPath();
  ctx.arc(cx, cy, R + 0.5 * dpr, 0, Math.PI * 2);
  ctx.stroke();
  ctx.globalAlpha = 1;
}

export const HalftoneSphere: React.FC<{ className?: string }> = ({ className }) => {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    try {
      draw(canvas);
    } catch {
      return; // Canvas unsupported: decorative only, so render nothing.
    }

    if (typeof ResizeObserver === 'undefined') return;
    let lastWidth = canvas.clientWidth;
    let frame = 0;
    const observer = new ResizeObserver(() => {
      const w = canvas.clientWidth;
      if (w === lastWidth) return;
      lastWidth = w;
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        try {
          draw(canvas);
        } catch {
          /* decorative */
        }
      });
    });
    observer.observe(canvas);
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
    };
  }, []);

  return <canvas ref={ref} className={className} aria-hidden="true" />;
};
