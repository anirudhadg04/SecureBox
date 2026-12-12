import {
  LOGO_BODY,
  LOGO_EDGES,
  LOGO_KEYHOLE,
  LOGO_KEYHOLE_RING,
  LOGO_SHACKLE,
  LOGO_VIEWBOX,
} from '../../logo';

/** The SecureBox mark. Painted in currentColor, so it takes the active theme's colour. */
export function SecureBoxLogo({ size = 32, className }: { size?: number; className?: string }) {
  const { cx, cy, r } = LOGO_KEYHOLE_RING;
  return (
    <svg
      className={className}
      width={size}
      height={size}
      viewBox={LOGO_VIEWBOX}
      aria-hidden="true"
      focusable="false"
    >
      <path d={LOGO_SHACKLE} fill="none" stroke="currentColor" strokeWidth={7} strokeLinecap="round" />
      <path d={LOGO_BODY} fill="currentColor" stroke="currentColor" strokeWidth={4} strokeLinejoin="round" />
      <path
        d={LOGO_EDGES}
        fill="none"
        stroke="var(--logo-ink, #0a0d14)"
        strokeWidth={2.4}
        strokeLinejoin="round"
        strokeLinecap="round"
      />
      <circle cx={cx} cy={cy} r={r} fill="currentColor" stroke="var(--logo-ink, #0a0d14)" strokeWidth={2.4} />
      <path d={LOGO_KEYHOLE} fill="var(--logo-ink, #0a0d14)" />
    </svg>
  );
}
