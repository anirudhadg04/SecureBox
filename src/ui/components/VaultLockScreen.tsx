import React, { useEffect, useId, useRef, useState } from 'react';
import { Lock, LifeBuoy, ArrowLeft, Eye, EyeOff, X } from 'lucide-react';
import { useAuth, VaultUnlockError } from '../context/AuthContext';
import { api } from '../../services/api';
import { useModalA11y } from '../hooks/useModalA11y';
import { combineRecoveryShares, parseRecoveryCode } from '../../core/recovery/recoveryKit';

type Step = 'unlock' | 'recover';

/**
 * The only thing shown while the vault is locked: one password field.
 *
 * Recovery appears only when it is actually needed, i.e. the password is the correct account
 * password but the vault is still sealed under an older one (after an email reset). The password
 * typed in the first step is reused so the user only has to paste the recovery code.
 */
export const VaultLockScreen: React.FC<{ compact?: boolean }> = ({ compact = false }) => {
  const { user, unlockVault, recoverVault, vaultLockReason } = useAuth();
  const [step, setStep] = useState<Step>(vaultLockReason === 'password_mismatch' ? 'recover' : 'unlock');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [secret, setSecret] = useState('');
  const [useShares, setUseShares] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hasKit, setHasKit] = useState<boolean | undefined>(undefined);
  /** Account password confirmed in the unlock step, carried into recovery so it is not asked twice. */
  const confirmedPassword = useRef<string | null>(null);
  const ids = { pw: useId(), secret: useId(), err: useId() };
  const firstField = useRef<HTMLInputElement & HTMLTextAreaElement>(null);

  useEffect(() => {
    if (step !== 'recover') return;
    let alive = true;
    api
      .getRecoveryKit()
      .then((kit) => alive && setHasKit(Boolean(kit)))
      .catch(() => alive && setHasKit(true));
    return () => {
      alive = false;
    };
  }, [step]);

  useEffect(() => {
    firstField.current?.focus();
  }, [step, useShares, hasKit]);

  // Never keep a typed password around longer than this screen.
  useEffect(() => () => void (confirmedPassword.current = null), []);

  const goBack = () => {
    confirmedPassword.current = null;
    setStep('unlock');
    setSecret('');
    setError(null);
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) return;
    setBusy(true);
    setError(null);
    try {
      await unlockVault(password);
      setPassword('');
    } catch (err) {
      if (err instanceof VaultUnlockError && err.code === 'password_mismatch') {
        confirmedPassword.current = password;
        setPassword('');
        setStep('recover');
      } else {
        setError(err instanceof Error ? err.message : 'Could not unlock your vault.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    const accountPassword = confirmedPassword.current ?? password;
    if (!secret.trim() || !accountPassword) return;
    setBusy(true);
    setError(null);
    try {
      const raw = useShares || /SBRS-/i.test(secret)
        ? await combineRecoveryShares(secret.split(/\r?\n/).filter((l) => l.trim()))
        : await parseRecoveryCode(secret);
      try {
        // On success the vault unlocks and the replacement kit is shown app-wide.
        await recoverVault(accountPassword, raw);
      } finally {
        raw.fill(0);
      }
      confirmedPassword.current = null;
      setSecret('');
      setPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'That recovery code did not work.');
    } finally {
      setBusy(false);
    }
  };

  if (!user) return null;

  const errorEl = error && (
    <p id={ids.err} className="lock-error" role="alert">
      {error}
    </p>
  );

  return (
    <div className={`vault-lock${compact ? ' vault-lock-compact' : ''}`}>
      <div className="vault-lock-card">
        <div className="vault-lock-icon" aria-hidden="true">
          {step === 'unlock' ? <Lock size={26} /> : <LifeBuoy size={26} />}
        </div>

        {step === 'unlock' ? (
          <form onSubmit={handleUnlock} noValidate>
            <h2 className="vault-lock-title">Your vault is locked</h2>
            <p className="vault-lock-sub">Enter your password to open it, {user.username}.</p>

            <label className="sr-only" htmlFor={ids.pw}>
              Password
            </label>
            <div className="lock-input-wrap">
              <input
                id={ids.pw}
                ref={firstField}
                className="form-input lock-input"
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                placeholder="Password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={busy}
                aria-invalid={Boolean(error)}
                aria-describedby={error ? ids.err : undefined}
              />
              <button
                type="button"
                className="lock-reveal"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                {showPassword ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
              </button>
            </div>
            {errorEl}
            <button type="submit" className="btn btn-primary lock-submit" disabled={busy || !password}>
              {busy ? 'Unlocking…' : 'Unlock'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleRecover} noValidate>
            <h2 className="vault-lock-title">Your password was changed</h2>
            {hasKit === false ? (
              <>
                <p className="vault-lock-sub">
                  Your files are still locked with your previous password, and no recovery code was set up for this account.
                  Unlock with your previous password instead, then set up a recovery code so this cannot happen again.
                </p>
                <button type="button" className="btn btn-primary lock-submit" onClick={goBack}>
                  Use previous password
                </button>
              </>
            ) : (
              <>
                <p className="vault-lock-sub">
                  Your files are still locked with your previous password. Enter the recovery code you saved when you
                  created your account to move them to your new password.
                </p>

                <label className="sr-only" htmlFor={ids.secret}>
                  {useShares ? 'Recovery shares, one per line' : 'Recovery code'}
                </label>
                {useShares ? (
                  <textarea
                    id={ids.secret}
                    ref={firstField}
                    className="form-input lock-input lock-mono"
                    rows={4}
                    spellCheck={false}
                    autoComplete="off"
                    placeholder={'SBRS-…\nSBRS-…'}
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    disabled={busy}
                  />
                ) : (
                  <input
                    id={ids.secret}
                    ref={firstField}
                    className="form-input lock-input lock-mono"
                    spellCheck={false}
                    autoComplete="off"
                    placeholder="SBRC-XXXX-XXXX-…"
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    disabled={busy}
                  />
                )}

                {!confirmedPassword.current && (
                  <>
                    <label className="sr-only" htmlFor={ids.pw}>
                      Your new password
                    </label>
                    <input
                      id={ids.pw}
                      className="form-input lock-input"
                      type="password"
                      autoComplete="current-password"
                      placeholder="Your new password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      disabled={busy}
                    />
                  </>
                )}

                {errorEl}
                <button
                  type="submit"
                  className="btn btn-primary lock-submit"
                  disabled={busy || !secret.trim() || !(confirmedPassword.current || password)}
                >
                  {busy ? 'Restoring…' : 'Restore my files'}
                </button>
                <button type="button" className="lock-link" onClick={() => setUseShares((v) => !v)} disabled={busy}>
                  {useShares ? 'I have a single recovery code' : 'I split my code into shares'}
                </button>
              </>
            )}
            <button type="button" className="lock-link" onClick={goBack} disabled={busy}>
              <ArrowLeft size={13} aria-hidden="true" /> Try a different password
            </button>
          </form>
        )}

        <p className="vault-lock-foot">
          Your files are decrypted only in this browser. SecureBox's servers never see your keys or your files.
        </p>
      </div>
    </div>
  );
};

/** The lock screen in a dialog, for actions outside the vault page that need the vault open. */
export const UnlockVaultDialog: React.FC<{ onClose: () => void; onUnlocked: () => void }> = ({ onClose, onUnlocked }) => {
  const { isVaultUnlocked } = useAuth();
  const dialogRef = useModalA11y<HTMLDivElement>(onClose);
  const notified = useRef(false);

  useEffect(() => {
    if (isVaultUnlocked && !notified.current) {
      notified.current = true;
      onUnlocked();
    }
  }, [isVaultUnlocked, onUnlocked]);

  return (
    <div className="modal-backdrop">
      <div ref={dialogRef} className="modal-card panel-card" role="dialog" aria-modal="true" aria-label="Unlock your vault" style={{ position: 'relative' }}>
        <button type="button" className="ks-icon-btn" onClick={onClose} aria-label="Close" style={{ position: 'absolute', top: 12, right: 12 }}>
          <X size={15} aria-hidden="true" />
        </button>
        <VaultLockScreen compact />
      </div>
    </div>
  );
};
