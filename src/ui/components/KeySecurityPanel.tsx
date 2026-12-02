import React, { useEffect, useId, useState } from 'react';
import { KeyRound, LifeBuoy, RefreshCcw, Copy, Download, Check } from 'lucide-react';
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
      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginTop: '12px' }}>
        <button type="button" className="btn btn-secondary btn-sm" onClick={copy}>
          {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={download}>
          <Download size={14} aria-hidden="true" />
          <span>Download .txt</span>
        </button>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '12px' }}>
        <input id={confirmId} type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
        <label htmlFor={confirmId}>I have stored my recovery {kit.mode === 'code' ? 'code' : 'shares'} safely.</label>
      </div>
      <button type="button" className="btn btn-primary btn-sm" style={{ marginTop: '12px' }} disabled={!confirmed} onClick={onDone}>
        Done
      </button>
    </div>
  );
};

/** Recovery form shown while the vault is locked (e.g. after a password reset). */
const RecoverVaultForm: React.FC = () => {
  const { recoverVault } = useAuth();
  const [password, setPassword] = useState('');
  const [mode, setMode] = useState<'code' | 'shares'>('code');
  const [secretText, setSecretText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ documents: number; newKit: RecoveryKitOutput | null } | null>(null);
  const ids = { pw: useId(), secret: useId(), help: useId() };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const secret =
        mode === 'code' ? await parseRecoveryCode(secretText) : await combineRecoveryShares(secretText.split(/\r?\n/));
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
    <form onSubmit={submit} aria-describedby={ids.help}>
      <p id={ids.help} className="form-help-strong">
        If your password was reset, your vault keys are still sealed under the old one. Your recovery kit unseals them and
        re-protects everything under your current password.
      </p>
      {error && <Banner variant="error" title="Recovery failed">{error}</Banner>}
      <div className="form-group">
        <label className="form-label" htmlFor={ids.pw}>Current account password</label>
        <input id={ids.pw} className="form-input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required disabled={busy} />
      </div>
      <fieldset className="form-group" style={{ border: 'none' }} disabled={busy}>
        <legend className="form-label">Recovery kit type</legend>
        <label style={{ marginRight: '16px' }}>
          <input type="radio" name="recovery-mode" checked={mode === 'code'} onChange={() => setMode('code')} /> Single code
        </label>
        <label>
          <input type="radio" name="recovery-mode" checked={mode === 'shares'} onChange={() => setMode('shares')} /> Shares (one per line)
        </label>
      </fieldset>
      <div className="form-group">
        <label className="form-label" htmlFor={ids.secret}>{mode === 'code' ? 'Recovery code' : 'Recovery shares'}</label>
        <textarea
          id={ids.secret}
          className="form-input"
          rows={mode === 'code' ? 2 : 5}
          spellCheck={false}
          autoComplete="off"
          placeholder={mode === 'code' ? 'SBRC-XXXX-XXXX-…' : 'SBRS-2-1-ABCD-…\nSBRS-2-3-ABCD-…'}
          value={secretText}
          onChange={(e) => setSecretText(e.target.value)}
          required
          disabled={busy}
        />
      </div>
      <button type="submit" className="btn btn-primary btn-sm" disabled={busy || !password || !secretText.trim()}>
        <LifeBuoy size={14} aria-hidden="true" />
        <span>{busy ? 'Recovering…' : 'Recover vault'}</span>
      </button>
    </form>
  );
};

/** Key rotation and recovery-kit management for an unlocked vault. */
const ManageKeys: React.FC = () => {
  const { sharingKeyVersion, rotateSharingKeypair, createRecoveryKit, sessionEpoch } = useAuth();
  const [kitRecord, setKitRecord] = useState<RecoveryKitRecord | null | undefined>(undefined);
  const [rotating, setRotating] = useState(false);
  const [status, setStatus] = useState<{ variant: 'success' | 'error'; text: string } | null>(null);

  const [password, setPassword] = useState('');
  const [mode, setMode] = useState<'code' | 'shamir'>('code');
  const [threshold, setThreshold] = useState(2);
  const [shareCount, setShareCount] = useState(3);
  const [creating, setCreating] = useState(false);
  const [newKit, setNewKit] = useState<RecoveryKitOutput | null>(null);
  const ids = { pw: useId(), m: useId(), n: useId() };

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
      setPassword('');
      refreshKit();
    } catch (err) {
      setStatus({ variant: 'error', text: err instanceof Error ? err.message : 'Could not create recovery kit.' });
    } finally {
      setCreating(false);
    }
  };

  return (
    <div>
      <div aria-live="polite">{status && <Banner variant={status.variant}>{status.text}</Banner>}</div>

      <h4 className="section-subheading">Sharing keypair</h4>
      <p className="form-help-strong">
        Current key version: <strong>{sharingKeyVersion ?? '—'}</strong>. Rotating issues a new keypair; new shares to you use
        it, and existing shares are re-wrapped so nothing becomes unreadable.
      </p>
      <button type="button" className="btn btn-secondary btn-sm" onClick={rotate} disabled={rotating}>
        <RefreshCcw size={14} aria-hidden="true" />
        <span>{rotating ? 'Rotating…' : 'Rotate sharing keys'}</span>
      </button>

      <h4 className="section-subheading" style={{ marginTop: '20px' }}>Recovery kit</h4>
      <p className="form-help-strong">
        {kitRecord === undefined
          ? 'Checking recovery kit…'
          : kitRecord
            ? `A ${kitRecord.kind === 'shamir' ? `${kitRecord.threshold}-of-${kitRecord.shareCount} share` : 'single-code'} kit was created ${new Date(kitRecord.createdAt).toLocaleDateString()}. Creating a new one invalidates it.`
            : 'No recovery kit yet. Without one, forgetting your password means losing access to your vault.'}
      </p>

      {newKit ? (
        <RecoveryKitDisplay kit={newKit} onDone={() => setNewKit(null)} />
      ) : (
        <form onSubmit={create}>
          <fieldset className="form-group" style={{ border: 'none' }} disabled={creating}>
            <legend className="form-label">Kit type</legend>
            <label style={{ marginRight: '16px' }}>
              <input type="radio" name="kit-mode" checked={mode === 'code'} onChange={() => setMode('code')} /> Single recovery code
            </label>
            <label>
              <input type="radio" name="kit-mode" checked={mode === 'shamir'} onChange={() => setMode('shamir')} /> Split into shares (M of N)
            </label>
          </fieldset>
          {mode === 'shamir' && (
            <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
              <div className="form-group">
                <label className="form-label" htmlFor={ids.m}>Shares required (M)</label>
                <input id={ids.m} className="form-input" type="number" min={2} max={shareCount} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} disabled={creating} />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor={ids.n}>Total shares (N)</label>
                <input id={ids.n} className="form-input" type="number" min={Math.max(2, threshold)} max={16} value={shareCount} onChange={(e) => setShareCount(Number(e.target.value))} disabled={creating} />
              </div>
            </div>
          )}
          <div className="form-group">
            <label className="form-label" htmlFor={ids.pw}>Confirm account password</label>
            <input id={ids.pw} className="form-input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required disabled={creating} />
          </div>
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={creating || !password || (mode === 'shamir' && !(threshold >= 2 && shareCount >= threshold && shareCount <= 16))}
          >
            <KeyRound size={14} aria-hidden="true" />
            <span>{creating ? 'Creating…' : kitRecord ? 'Replace recovery kit' : 'Create recovery kit'}</span>
          </button>
        </form>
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
        <KeyRound size={16} aria-hidden="true" />
        <span>{isVaultUnlocked ? 'Key security & recovery' : 'Forgot the password your vault was created with? Recover with your kit'}</span>
      </summary>
      <div className="key-security-body">{isVaultUnlocked ? <ManageKeys /> : <RecoverVaultForm />}</div>
    </details>
  );
};
