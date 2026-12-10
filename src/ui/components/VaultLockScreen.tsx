import React, { useEffect, useId, useRef, useState } from 'react';
import { Lock, LifeBuoy, ArrowLeft, Eye, EyeOff, X, History, TriangleAlert, RotateCcw } from 'lucide-react';
import { useAuth, VaultUnlockError, RESET_VAULT_CONFIRMATION } from '../context/AuthContext';
import { api } from '../../services/api';
import { useModalA11y } from '../hooks/useModalA11y';
import { combineRecoveryShares, parseRecoveryCode } from '../../core/recovery/recoveryKit';
import { RestorePointList, useRestorePoints } from './RestorePoints';

/**
 * unlock:   the normal case, one password field.
 * recover:  password is right but the vault predates a reset, and a recovery code exists.
 * previous: unlock with the pre-reset password; the vault is then moved to the current password.
 * reset:    nothing can open the vault any more; offer to set it aside and start an empty one.
 * restore:  bring back an earlier vault or replaced keys (kept 7 days), e.g. after a takeover.
 */
type Step = 'unlock' | 'recover' | 'previous' | 'reset' | 'restore';

const ICONS: Record<Step, React.ReactNode> = {
  unlock: <Lock size={26} />,
  recover: <LifeBuoy size={26} />,
  previous: <History size={26} />,
  reset: <TriangleAlert size={26} />,
  restore: <RotateCcw size={26} />,
};

/**
 * The only thing shown while the vault is locked: one password field.
 *
 * The other steps appear only when actually needed, i.e. the password is the correct account
 * password but the vault is still sealed under an older one (after an email reset). The password
 * typed in the first step is reused, so later steps only ask for what is missing.
 */
export const VaultLockScreen: React.FC<{ compact?: boolean }> = ({ compact = false }) => {
  const { user, unlockVault, recoverVault, migrateFromPreviousPassword, startFreshVault, vaultLockReason } = useAuth();
  const [step, setStep] = useState<Step>(vaultLockReason === 'password_mismatch' ? 'recover' : 'unlock');
  const [password, setPassword] = useState('');
  const [previousPassword, setPreviousPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [secret, setSecret] = useState('');
  const [useShares, setUseShares] = useState(false);
  const [confirmText, setConfirmText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hasKit, setHasKit] = useState<boolean | undefined>(undefined);
  const [docCount, setDocCount] = useState<number | null>(null);
  /** Account password confirmed in the unlock step, carried forward so it is not asked twice. */
  const confirmedPassword = useRef<string | null>(null);
  const ids = { pw: useId(), prev: useId(), secret: useId(), confirm: useId(), err: useId() };
  const firstField = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  // Only looked up once the normal unlock has failed: restoring is a way out, not a daily option.
  const [restorePoints] = useRestorePoints(step !== 'unlock');
  const [restoreNote, setRestoreNote] = useState<string | null>(null);

  // Is there a recovery code to ask for? If not, go straight to the previous-password option.
  useEffect(() => {
    if (step !== 'recover' || hasKit !== undefined) return;
    let alive = true;
    api
      .getRecoveryKit()
      .then((kit) => {
        if (!alive) return;
        setHasKit(Boolean(kit));
        if (!kit) setStep('previous');
      })
      .catch(() => alive && setHasKit(true));
    return () => {
      alive = false;
    };
  }, [step, hasKit]);

  useEffect(() => {
    if (step !== 'reset') return;
    api
      .listDocuments()
      .then((r) => setDocCount(r.documents.length))
      .catch(() => setDocCount(null));
  }, [step]);

  useEffect(() => {
    firstField.current?.focus();
  }, [step, useShares]);

  // Never keep a typed password around longer than this screen.
  useEffect(() => () => void (confirmedPassword.current = null), []);

  const go = (next: Step) => {
    setStep(next);
    setError(null);
    setSecret('');
    setPreviousPassword('');
    setConfirmText('');
  };

  const startOver = () => {
    confirmedPassword.current = null;
    setPassword('');
    go('unlock');
  };

  /** The current account password: confirmed earlier, or typed into this step's extra field. */
  const currentPassword = () => confirmedPassword.current ?? password;
  const needsCurrentPassword = !confirmedPassword.current;

  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof Error ? err.message : fallback);
    } finally {
      setBusy(false);
    }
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
        go('recover');
      } else {
        setError(err instanceof Error ? err.message : 'Could not unlock your vault.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = (e: React.FormEvent) => {
    e.preventDefault();
    if (!secret.trim() || !currentPassword()) return;
    void run(async () => {
      const raw =
        useShares || /SBRS-/i.test(secret)
          ? await combineRecoveryShares(secret.split(/\r?\n/).filter((l) => l.trim()))
          : await parseRecoveryCode(secret);
      try {
        // On success the vault unlocks and the replacement code is shown app-wide.
        await recoverVault(currentPassword(), raw);
      } finally {
        raw.fill(0);
      }
      confirmedPassword.current = null;
    }, 'That recovery code did not work.');
  };

  const handlePrevious = (e: React.FormEvent) => {
    e.preventDefault();
    if (!previousPassword || !currentPassword()) return;
    void run(async () => {
      // Re-seals everything under the current password and issues a recovery code (shown app-wide).
      await migrateFromPreviousPassword(previousPassword, currentPassword());
      confirmedPassword.current = null;
    }, 'Could not unlock with that password.');
  };

  const handleReset = (e: React.FormEvent) => {
    e.preventDefault();
    if (confirmText !== RESET_VAULT_CONFIRMATION || !currentPassword()) return;
    void run(async () => {
      await startFreshVault(currentPassword());
      confirmedPassword.current = null;
    }, 'Could not reset your vault.');
  };

  if (!user) return null;

  const errorEl = error && (
    <p id={ids.err} className="lock-error" role="alert">
      {error}
    </p>
  );

  const currentPasswordField = needsCurrentPassword && (
    <>
      <label className="sr-only" htmlFor={ids.pw}>
        Your current password
      </label>
      <input
        id={ids.pw}
        className="form-input lock-input"
        type="password"
        autoComplete="current-password"
        placeholder="Your current password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        disabled={busy}
      />
    </>
  );

  return (
    <div className={`vault-lock${compact ? ' vault-lock-compact' : ''}`}>
      <div className="vault-lock-card">
        <div className={`vault-lock-icon${step === 'reset' ? ' is-danger' : ''}`} aria-hidden="true">
          {ICONS[step]}
        </div>

        {step === 'unlock' && (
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
        )}

        {step === 'recover' && (
          <form onSubmit={handleRecover} noValidate>
            <h2 className="vault-lock-title">Your password was changed</h2>
            <p className="vault-lock-sub">
              Your files are still locked with your previous password. Enter the recovery code you saved to move them to
              your new password.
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
            {currentPasswordField}
            {errorEl}
            <button type="submit" className="btn btn-primary lock-submit" disabled={busy || !secret.trim() || !currentPassword()}>
              {busy ? 'Restoring…' : 'Restore my files'}
            </button>
            <button type="button" className="lock-link" onClick={() => setUseShares((v) => !v)} disabled={busy}>
              {useShares ? 'I have a single recovery code' : 'I split my code into shares'}
            </button>
            <button type="button" className="lock-link" onClick={() => go('previous')} disabled={busy}>
              I lost my recovery code
            </button>
          </form>
        )}

        {step === 'previous' && (
          <form onSubmit={handlePrevious} noValidate>
            <h2 className="vault-lock-title">Your password was changed</h2>
            <p className="vault-lock-sub">
              Your files are still locked with the password you used before the reset
              {hasKit === false ? ', and this account has no recovery code' : ''}. Enter that previous password once and
              we'll move your files to your new one.
            </p>

            <label className="sr-only" htmlFor={ids.prev}>
              Previous password
            </label>
            <input
              id={ids.prev}
              ref={firstField}
              className="form-input lock-input"
              type="password"
              autoComplete="off"
              placeholder="Previous password"
              value={previousPassword}
              onChange={(e) => setPreviousPassword(e.target.value)}
              disabled={busy}
            />
            {currentPasswordField}
            {errorEl}
            <button type="submit" className="btn btn-primary lock-submit" disabled={busy || !previousPassword || !currentPassword()}>
              {busy ? 'Updating…' : 'Unlock and update'}
            </button>
            {hasKit && (
              <button type="button" className="lock-link" onClick={() => go('recover')} disabled={busy}>
                Use my recovery code instead
              </button>
            )}
            <button type="button" className="lock-link" onClick={() => go('reset')} disabled={busy}>
              I don't remember my previous password
            </button>
          </form>
        )}

        {step === 'reset' && (
          <form onSubmit={handleReset} noValidate>
            <h2 className="vault-lock-title">Start over with an empty vault</h2>
            <p className="vault-lock-sub">
              Without your previous password or a recovery code, nobody can decrypt your existing files, including SecureBox.
              That is what keeps them private. You can set{' '}
              {docCount === null ? 'them' : `your ${docCount} file${docCount === 1 ? '' : 's'}`} aside and start a new, empty
              vault. Files others shared with you will need to be shared again.
            </p>
            <p className="vault-lock-sub">
              The old files stay encrypted on the server for 7 days, in case you find your password or code. You can restore
              them from Security &amp; recovery until then; after that they are deleted for good.
            </p>

            <label className="lock-label" htmlFor={ids.confirm}>
              Type <strong>{RESET_VAULT_CONFIRMATION}</strong> to confirm
            </label>
            <input
              id={ids.confirm}
              ref={firstField}
              className="form-input lock-input"
              autoComplete="off"
              spellCheck={false}
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
              disabled={busy}
            />
            {currentPasswordField}
            {errorEl}
            <button
              type="submit"
              className="btn lock-submit lock-danger"
              disabled={busy || confirmText !== RESET_VAULT_CONFIRMATION || !currentPassword()}
            >
              {busy ? 'Deleting…' : 'Delete and start over'}
            </button>
            <button type="button" className="lock-link" onClick={() => go('previous')} disabled={busy}>
              <ArrowLeft size={13} aria-hidden="true" /> I remember it, go back
            </button>
          </form>
        )}

        {step === 'restore' && (
          <div>
            <h2 className="vault-lock-title">Restore an earlier version</h2>
            <p className="vault-lock-sub">
              These were replaced in the last 7 days. Restoring brings the files and keys back; you still need the password or
              recovery code that protected them to open them.
            </p>
            <div aria-live="polite">{restoreNote && <p className="vault-lock-sub">{restoreNote}</p>}</div>
            {restorePoints && restorePoints.length > 0 ? (
              <RestorePointList
                points={restorePoints}
                knownPassword={confirmedPassword.current}
                onRestored={({ unlocked }) => {
                  if (!unlocked) {
                    setRestoreNote('Restored. Open it with the password or recovery code it was protected by.');
                    go('recover');
                  }
                }}
              />
            ) : (
              <p className="vault-lock-sub">Nothing to restore.</p>
            )}
          </div>
        )}

        {(step === 'recover' || step === 'previous' || step === 'reset') && restorePoints && restorePoints.length > 0 && (
          <button type="button" className="lock-link" onClick={() => go('restore')} disabled={busy}>
            <RotateCcw size={13} aria-hidden="true" /> Restore an earlier version (last 7 days)
          </button>
        )}

        {step !== 'unlock' && step !== 'reset' && (
          <button type="button" className="lock-link lock-link-back" onClick={startOver} disabled={busy}>
            <ArrowLeft size={13} aria-hidden="true" /> Back to sign-in password
          </button>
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
