import React, { useEffect, useId, useState } from 'react';
import { RotateCcw } from 'lucide-react';
import { api, RestorePoint, RestorePointReason } from '../../services/api';
import { useAuth } from '../context/AuthContext';
import { Banner } from './common/Banner';

const LABELS: Record<RestorePointReason, string> = {
  vault_reset: 'Vault before "start over"',
  recovery_kit_replaced: 'Previous recovery code',
  vault_key_resealed: 'Vault lock before a recovery',
  rekey: 'Vault keys before the security upgrade',
  restore: 'State before a restore',
};

const describe = (p: RestorePoint) => {
  const days = Math.max(1, Math.ceil((p.purgeAt - Date.now()) / 86_400_000));
  const files = p.documentCount ? `${p.documentCount} file${p.documentCount === 1 ? '' : 's'} · ` : '';
  return `${new Date(p.createdAt).toLocaleDateString()} · ${files}${days} ${days === 1 ? 'day' : 'days'} left`;
};

/** Restore points from the last 7 days, newest first. Null while loading or on error. */
export function useRestorePoints(enabled = true): [RestorePoint[] | null, () => void] {
  const { sessionEpoch } = useAuth();
  const [points, setPoints] = useState<RestorePoint[] | null>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    api.listRestorePoints().then(
      (p) => alive && setPoints(p),
      () => alive && setPoints([])
    );
    return () => {
      alive = false;
    };
  }, [enabled, sessionEpoch, tick]);
  return [points, () => setTick((t) => t + 1)];
}

/**
 * Lists restore points with a Restore action. Restoring asks for the account password unless
 * `knownPassword` was already confirmed on this screen.
 */
export const RestorePointList: React.FC<{
  points: RestorePoint[];
  knownPassword?: string | null;
  onRestored: (result: { documents: number; unlocked: boolean }) => void;
}> = ({ points, knownPassword, onRestored }) => {
  const { restoreRestorePoint } = useAuth();
  const [selected, setSelected] = useState<string | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pwId = useId();

  const restore = async (id: string, pw: string) => {
    setBusy(true);
    setError(null);
    try {
      const result = await restoreRestorePoint(pw, id);
      setSelected(null);
      setPassword('');
      onRestored(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Restore failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="restore-points">
      <div aria-live="polite">{error && <Banner variant="error">{error}</Banner>}</div>
      <ul>
        {points.map((p) => (
          <li key={p.id}>
            <div className="restore-point-row">
              <div className="restore-point-text">
                <span className="restore-point-label">{LABELS[p.reason] ?? 'Earlier state'}</span>
                <span className="restore-point-meta">{describe(p)}</span>
              </div>
              {selected !== p.id && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={() => (knownPassword ? void restore(p.id, knownPassword) : (setSelected(p.id), setError(null)))}
                  aria-label={`Restore: ${LABELS[p.reason] ?? 'earlier state'}`}
                >
                  <RotateCcw size={14} aria-hidden="true" />
                  <span>{busy && knownPassword ? 'Restoring…' : 'Restore'}</span>
                </button>
              )}
            </div>
            {selected === p.id && (
              <form
                className="restore-point-confirm"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (password) void restore(p.id, password);
                }}
              >
                <label className="sr-only" htmlFor={pwId}>
                  Account password
                </label>
                <input
                  id={pwId}
                  className="form-input ks-input"
                  type="password"
                  autoComplete="current-password"
                  placeholder="Account password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  disabled={busy}
                  autoFocus
                />
                <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !password}>
                  {busy ? 'Restoring…' : 'Restore'}
                </button>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => setSelected(null)} disabled={busy}>
                  Cancel
                </button>
              </form>
            )}
          </li>
        ))}
      </ul>
      <p className="restore-point-note">What you replace is kept as a restore point too, so a restore can be undone.</p>
    </div>
  );
};
