import React, { useState } from 'react';
import { Check, Moon, Mountain, Sun, Waves, X } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { useModalA11y } from '../hooks/useModalA11y';
import {
  ACCENTS,
  GLASS_MAX,
  GLASS_MIN,
  THEME_DEFAULT_ACCENT,
  applyAppearance,
  isAccent,
  isTheme,
  sanitizeAppearance,
} from '../appearance';
import type { Accent, Appearance, Theme } from '../appearance';

interface AppearanceModalProps {
  /** The saved appearance; restored if the dialog is dismissed without applying. */
  current: Appearance;
  onApply: (value: Appearance) => void;
  onClose: () => void;
}

const THEME_OPTIONS: ReadonlyArray<{ id: Theme; label: string; Icon: LucideIcon }> = [
  { id: 'purple', label: 'Purple Mountain', Icon: Mountain },
  { id: 'dark', label: 'Dark Mode', Icon: Moon },
  { id: 'light', label: 'Light Mode', Icon: Sun },
  { id: 'ocean', label: 'Ocean Breeze', Icon: Waves },
];

const ACCENT_LABELS: Readonly<Record<Accent, string>> = {
  violet: 'Violet',
  blue: 'Blue',
  cyan: 'Cyan',
  pink: 'Pink',
  orange: 'Orange',
};

const GLASS_LABELS = ['Subtle', 'Light', 'Balanced', 'Rich', 'Maximum'];

export const AppearanceModal: React.FC<AppearanceModalProps> = ({ current, onApply, onClose }) => {
  const [draft, setDraft] = useState<Appearance>(() => sanitizeAppearance(current));

  const cancel = () => {
    applyAppearance(current);
    onClose();
  };

  const dialogRef = useModalA11y<HTMLDivElement>(cancel);

  // Live preview: every change is validated, then applied as data-* tokens only.
  const update = (next: Partial<Appearance>) => {
    const value = sanitizeAppearance({ ...draft, ...next });
    setDraft(value);
    applyAppearance(value);
  };

  const onThemeChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const theme = e.target.value;
    if (isTheme(theme)) update({ theme, accent: THEME_DEFAULT_ACCENT[theme] });
  };

  const onAccentChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const accent = e.target.value;
    if (isAccent(accent)) update({ accent });
  };

  const onGlassChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    update({ glass: Math.round(Number(e.target.value)) });
  };

  const apply = () => {
    onApply(draft);
    onClose();
  };

  return (
    <div className="modal-backdrop" onClick={cancel}>
      <div
        ref={dialogRef}
        className="modal-card panel-card appearance-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="appearance-title"
        aria-describedby="appearance-sub"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="appearance-head">
          <div>
            <h2 id="appearance-title" className="appearance-title">UI options</h2>
            <p id="appearance-sub" className="appearance-sub">
              Previewing live. Saved on this device only.
            </p>
          </div>
          <button type="button" className="ks-icon-btn" onClick={cancel} aria-label="Close UI options">
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <fieldset className="appearance-group">
          <legend className="appearance-legend">Theme</legend>
          <div className="theme-grid">
            {THEME_OPTIONS.map(({ id, label, Icon }) => (
              <label key={id} className="theme-option">
                <input
                  type="radio"
                  name="sb-theme"
                  value={id}
                  checked={draft.theme === id}
                  onChange={onThemeChange}
                />
                <span className={`theme-swatch theme-swatch-${id}`} aria-hidden="true">
                  <Icon size={18} />
                </span>
                <span>{label}</span>
              </label>
            ))}
          </div>
        </fieldset>

        <fieldset className="appearance-group">
          <legend className="appearance-legend">Glass intensity</legend>
          <div className="glass-range-row">
            <input
              type="range"
              className="glass-range"
              min={GLASS_MIN}
              max={GLASS_MAX}
              step={1}
              value={draft.glass}
              onChange={onGlassChange}
              aria-label="Glass intensity"
              aria-valuetext={GLASS_LABELS[draft.glass - 1]}
            />
            <span className="glass-range-value" aria-hidden="true">
              {GLASS_LABELS[draft.glass - 1]}
            </span>
          </div>
        </fieldset>

        <fieldset className="appearance-group">
          <legend className="appearance-legend">Accent color</legend>
          <div className="accent-row">
            {ACCENTS.map((id) => (
              <label key={id} className="accent-option" title={ACCENT_LABELS[id]}>
                <input
                  type="radio"
                  name="sb-accent"
                  value={id}
                  checked={draft.accent === id}
                  onChange={onAccentChange}
                  aria-label={ACCENT_LABELS[id]}
                />
                <span className={`accent-dot accent-dot-${id}`} aria-hidden="true">
                  <Check size={16} strokeWidth={3} />
                </span>
              </label>
            ))}
          </div>
        </fieldset>

        <div className="appearance-actions">
          <button type="button" className="btn btn-secondary btn-sm" onClick={cancel}>
            Cancel
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={apply}>
            <Check size={14} aria-hidden="true" />
            <span>Apply</span>
          </button>
        </div>
      </div>
    </div>
  );
};
