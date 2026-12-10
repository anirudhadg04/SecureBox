import React, { useEffect, useId, useState } from 'react';
import { KeyRound, LifeBuoy, RefreshCcw, Copy, Download, Check, ChevronDown, ShieldCheck, ShieldAlert, X } from 'lucide-react';
import { useAuth, RecoveryKitOutput } from '../context/AuthContext';
import { api, RecoveryKitRecord } from '../../services/api';
import { Banner } from './common/Banner';
import { combineRecoveryShares, parseRecoveryCode } from '../../core/recovery/recoveryKit';

/**
 * Shows a freshly generated recovery code or share set exactly once, with copy and download.
 */
export const RecoveryKitDisplay: React.FC<{ kit: RecoveryKitOutput; onDone: () => void }> = ({ kit, onDone }) => {
  const [copied, setCopied] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const confirmId = useId();
  const text =
    kit.mode === 'code'
      ? `SecureBox recovery code\n\n${kit.code}\n`
      : `SecureBox recovery shares (any ${kit.threshold} of ${kit.shares.length} restore your vault)\n\n${kit.shares.join('\n')}\n`;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      setCopied(false);
    }
  };

  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = kit.mode === 'code' ? 'securebox-recovery-code.txt' : 'securebox-recovery-shares.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="recovery-kit-output">
      <Banner variant="warning" title="Store this now — it will not be shown again">
        {kit.mode === 'code'
          ? 'Anyone with this code and access to your account can unlock your vault. Keep it offline, e.g. printed in a safe place.'
          : `Give each share to a different trusted person or place. Any ${kit.threshold} of them restore your vault; fewer reveal nothing.`}
      </Banner>
      {kit.mode === 'code' ? (
        <p className="recovery-code" aria-label="Recovery code">
          <code>{kit.code}</code>
        </p>
      ) : (
        <ol className="recovery-share-list" aria-label="Recovery shares">
          {kit.shares.map((share) => (
            <li key={share}>
              <code>{share}</code>
            </li>
          ))}
        </ol>
      )}
      <div className="ks-kit-actions">
        <button type="button" className="ks-icon-btn" onClick={copy} aria-label={copied ? 'Copied' : 'Copy to clipboard'} title="Copy">
          {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
        </button>
        <button type="button" className="ks-icon-btn" onClick={download} aria-label="Download as text file" title="Download .txt">
          <Download size={15} aria-hidden="true" />
        </button>
        <label className="ks-confirm" htmlFor={confirmId}>
          <input id={confirmId} type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          <span>I've stored it safely</span>
        </label>
        <button type="button" className="btn btn-primary btn-sm" disabled={!confirmed} onClick={onDone}>
          Done
        </button>
      </div>
    </div>
  );
};

/** Recovery form shown while the vault is locked (e.g. after a password reset). */
const RecoverVaultForm: React.FC = () => {
  const { recoverVault } = useAuth();
  const [password, setPassword] = useState('');
  const [secretText, setSecretText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ documents: number; newKit: RecoveryKitOutput | null } | null>(null);
  const ids = { pw: useId(), secret: useId(), help: useId() };

  // Shares are prefixed SBRS-; a single code is SBRC-. Detect instead of asking.
  const isShares = /SBRS-/i.test(secretText);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const secret = isShares
        ? await combineRecoveryShares(secretText.split(/\r?\n/).filter((l) => l.trim()))
        : await parseRecoveryCode(secretText);
      try {
        setResult(await recoverVault(password, secret));
      } finally {
        secret.fill(0);
      }
      setPassword('');
      setSecretText('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery failed.');
    } finally {
      setBusy(false);
    }
  };

  if (result) {
    return (
      <div>
        <Banner variant="success" title="Vault recovered">
          Re-wrapped {result.documents} document key{result.documents === 1 ? '' : 's'} under your current password. Your old
          recovery {result.newKit?.mode === 'shamir' ? 'shares are' : 'code is'} now invalid; here is the replacement.
        </Banner>
        {result.newKit && <RecoveryKitDisplay kit={result.newKit} onDone={() => setResult(null)} />}
      </div>
    );
  }

  return (
    <form onSubmit={submit} aria-describedby={ids.help} className="ks-tile ks-tile-wide">
      <p id={ids.help} className="ks-muted">
        Your vault is still sealed under your old password. Paste your recovery code, or your shares one per line, to re-protect
        it under your current password.
      </p>
      {error && <Banner variant="error" title="Recovery failed">{error}</Banner>}
      <div className="form-group">
        <label className="form-label" htmlFor={ids.secret}>
          {isShares ? 'Recovery shares' : 'Recovery code or shares'}
        </label>
        <textarea
          id={ids.secret}
          className="form-input ks-input"
          rows={isShares ? 4 : 2}
          spellCheck={false}
          autoComplete="off"
          placeholder={'SBRC-XXXX-XXXX-…\n(or SBRS-… shares, one per line)'}
          value={secretText}
          onChange={(e) => setSecretText(e.target.value)}
          required
          disabled={busy}
        />
      </div>
      <div className="ks-inline-row">
        <input
          id={ids.pw}
          className="form-input ks-input"
          type="password"
          autoComplete="current-password"
          placeholder="Current account password"
          aria-label="Current account password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          disabled={busy}
        />
        <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !password || !secretText.trim()}>
          <LifeBuoy size={14} aria-hidden="true" />
          <span>{busy ? 'Recovering…' : 'Recover vault'}</span>
        </button>
      </div>
    </form>
  );
};

/** Key rotation and recovery-kit management for an unlocked vault. */
const ManageKeys: React.FC = () => {
  const { sharingKeyVersion, rotateSharingKeypair, createRecoveryKit, sessionEpoch } = useAuth();
  const [kitRecord, setKitRecord] = useState<RecoveryKitRecord | null | undefined>(undefined);
  const [rotating, setRotating] = useState(false);
  const [status, setStatus] = useState<{ variant: 'success' | 'error'; text: string } | null>(null);

  const [formOpen, setFormOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [mode, setMode] = useState<'code' | 'shamir'>('code');
  const [threshold, setThreshold] = useState(2);
  const [shareCount, setShareCount] = useState(3);
  const [creating, setCreating] = useState(false);
  const [newKit, setNewKit] = useState<RecoveryKitOutput | null>(null);
  const ids = { pw: useId(), m: useId(), n: useId(), split: useId() };

  const refreshKit = () => {
    api.getRecoveryKit().then(setKitRecord).catch(() => setKitRecord(null));
  };
  useEffect(refreshKit, [sessionEpoch]);

  const rotate = async () => {
    if (!window.confirm('Rotate your sharing keypair? Documents shared with you will be re-wrapped to the new key.')) return;
    setRotating(true);
    setStatus(null);
    try {
      const r = await rotateSharingKeypair();
      setStatus({
        variant: 'success',
        text: `Rotated to key version ${r.keyVersion}. ${r.rewrappedShares} incoming share(s) re-wrapped${
          r.skippedShares ? `; ${r.skippedShares} remain readable via your retired key` : ''
        }.`,
      });
    } catch (err) {
      setStatus({ variant: 'error', text: err instanceof Error ? err.message : 'Key rotation failed.' });
    } finally {
      setRotating(false);
    }
  };

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setStatus(null);
    try {
      const kit = await createRecoveryKit(password, mode === 'code' ? { mode: 'code' } : { mode: 'shamir', threshold, shareCount });
      setNewKit(kit);
      setFormOpen(false);
      setPassword('');
      refreshKit();
    } catch (err) {
      setStatus({ variant: 'error', text: err instanceof Error ? err.message : 'Could not create recovery kit.' });
    } finally {
      setCreating(false);
    }
  };

  const shamirValid = threshold >= 2 && shareCount >= threshold && shareCount <= 16;
  const kitSummary = kitRecord
    ? `${kitRecord.kind === 'shamir' ? `${kitRecord.threshold}-of-${kitRecord.shareCount} shares` : 'Single code'} · ${new Date(kitRecord.createdAt).toLocaleDateString()}`
    : kitRecord === null
      ? 'Without a kit, a forgotten password means a lost vault.'
      : 'Checking…';

  return (
    <div>
      <div aria-live="polite">{status && <Banner variant={status.variant}>{status.text}</Banner>}</div>

      {newKit ? (
        <div className="ks-tile ks-tile-wide">
          <RecoveryKitDisplay kit={newKit} onDone={() => setNewKit(null)} />
        </div>
      ) : (
        <div className="ks-grid">
          {/* Recovery kit: the important one */}
          <section className={`ks-tile${formOpen ? ' ks-tile-wide' : ''}`} aria-labelledby={`${ids.pw}-h`}>
            <div className="ks-tile-head">
              <span className={`ks-tile-icon ${kitRecord ? 'is-ok' : 'is-warn'}`} aria-hidden="true">
                {kitRecord ? <ShieldCheck size={18} /> : <ShieldAlert size={18} />}
              </span>
              <div className="ks-tile-text">
                <h4 id={`${ids.pw}-h`} className="ks-tile-title">
                  Recovery kit
                  {kitRecord !== undefined && (
                    <span className={`ks-pill ${kitRecord ? 'is-ok' : 'is-warn'}`}>{kitRecord ? 'Active' : 'Not set up'}</span>
                  )}
                </h4>
                <p className="ks-muted">{kitSummary}</p>
              </div>
              {!formOpen ? (
                <button
                  type="button"
                  className={`btn btn-sm ${kitRecord ? 'btn-secondary ks-glass-btn' : 'btn-primary'}`}
                  onClick={() => setFormOpen(true)}
                  disabled={kitRecord === undefined}
                >
                  <KeyRound size={14} aria-hidden="true" />
                  <span>{kitRecord ? 'Replace' : 'Create kit'}</span>
                </button>
              ) : (
                <button type="button" className="ks-icon-btn" onClick={() => setFormOpen(false)} aria-label="Cancel" title="Cancel">
                  <X size={15} aria-hidden="true" />
                </button>
              )}
            </div>

            {formOpen && (
              <form onSubmit={create} className="ks-form">
                {kitRecord && <p className="ks-muted">Creating a new kit invalidates your current one.</p>}
                <details className="ks-advanced" open={mode === 'shamir'}>
                  <summary>
                    <ChevronDown size={14} aria-hidden="true" />
                    <span>Advanced</span>
                  </summary>
                  <label className="ks-confirm" htmlFor={ids.split}>
                    <input
                      id={ids.split}
                      type="checkbox"
                      checked={mode === 'shamir'}
                      onChange={(e) => setMode(e.target.checked ? 'shamir' : 'code')}
                      disabled={creating}
                    />
                    <span>Split into shares for trusted people (M of N)</span>
                  </label>
                  {mode === 'shamir' && (
                    <div className="ks-inline-row">
                      <label className="ks-num" htmlFor={ids.m}>
                        <input id={ids.m} className="form-input ks-input" type="number" min={2} max={shareCount} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} disabled={creating} />
                        <span>required</span>
                      </label>
                      <span className="ks-muted">of</span>
                      <label className="ks-num" htmlFor={ids.n}>
                        <input id={ids.n} className="form-input ks-input" type="number" min={Math.max(2, threshold)} max={16} value={shareCount} onChange={(e) => setShareCount(Number(e.target.value))} disabled={creating} />
                        <span>total shares</span>
                      </label>
                    </div>
                  )}
                </details>
                <div className="ks-inline-row">
                  <input
                    id={ids.pw}
                    className="form-input ks-input"
                    type="password"
                    autoComplete="current-password"
                    placeholder="Confirm account password"
                    aria-label="Confirm account password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    disabled={creating}
                  />
                  <button type="submit" className="btn btn-primary btn-sm" disabled={creating || !password || (mode === 'shamir' && !shamirValid)}>
                    <span>{creating ? 'Creating…' : 'Generate'}</span>
                  </button>
                </div>
              </form>
            )}
          </section>

          {/* Sharing keypair: secondary */}
          {!formOpen && (
            <section className="ks-tile" aria-label="Sharing key">
              <div className="ks-tile-head">
                <span className="ks-tile-icon" aria-hidden="true">
                  <KeyRound size={18} />
                </span>
                <div className="ks-tile-text">
                  <h4 className="ks-tile-title">
                    Sharing key
                    <span className="ks-pill">v{sharingKeyVersion ?? '—'}</span>
                  </h4>
                  <p className="ks-muted">Existing shares are re-wrapped on rotation.</p>
                </div>
                <button
                  type="button"
                  className="ks-icon-btn"
                  onClick={rotate}
                  disabled={rotating}
                  aria-label={rotating ? 'Rotating sharing keys' : 'Rotate sharing keys'}
                  title="Rotate sharing keys"
                >
                  <RefreshCcw size={15} aria-hidden="true" className={rotating ? 'ks-spin' : undefined} />
                </button>
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
};

export const KeySecurityPanel: React.FC = () => {
  const { user, isVaultUnlocked, vaultLockReason } = useAuth();
  if (!user) return null;
  return (
    <details className="key-security-panel" open={!isVaultUnlocked && vaultLockReason === 'password_mismatch'}>
      <summary>
        <span className="ks-summary-icon" aria-hidden="true">
          <KeyRound size={15} />
        </span>
        <span className="ks-summary-label">
          {isVaultUnlocked ? 'Key security & recovery' : 'Forgot the password your vault was created with? Recover with your kit'}
        </span>
        <ChevronDown size={16} aria-hidden="true" className="ks-summary-chevron" />
      </summary>
      <div className="key-security-body">{isVaultUnlocked ? <ManageKeys /> : <RecoverVaultForm />}</div>
    </details>
  );
};
