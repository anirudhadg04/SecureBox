import React, { useEffect, useState } from 'react';
import { MailCheck, RefreshCw, Send } from 'lucide-react';
import { api, ApiError } from '../../services/api';
import { useAuth } from '../context/AuthContext';
import { Banner } from './common/Banner';

/** True while the signed-in account still has to open its confirmation email. */
export function useNeedsEmailConfirmation(): boolean {
  const { user } = useAuth();
  return user?.emailVerified === false;
}

/**
 * The "check your inbox" controls: resend the link, or re-check after confirming. Also re-checks
 * whenever the tab regains focus, since the link usually opens in a new tab from the mail app.
 */
const ConfirmEmailActions: React.FC = () => {
  const { refreshUser } = useAuth();
  const [busy, setBusy] = useState<'resend' | 'check' | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    const onFocus = () => void refreshUser().catch(() => {});
    window.addEventListener('focus', onFocus);
    return () => window.removeEventListener('focus', onFocus);
  }, [refreshUser]);

  const resend = async () => {
    setBusy('resend');
    setMessage(null);
    try {
      const res = await api.resendVerification();
      if (res.alreadyVerified) await refreshUser();
      setMessage({ ok: true, text: res.message });
    } catch (err) {
      setMessage({ ok: false, text: err instanceof ApiError || err instanceof Error ? err.message : 'Could not send the email.' });
    } finally {
      setBusy(null);
    }
  };

  const check = async () => {
    setBusy('check');
    setMessage(null);
    try {
      await refreshUser();
      setMessage({ ok: false, text: "Not confirmed yet. Open the link in the email, then check again." });
    } catch {
      setMessage({ ok: false, text: 'Could not reach the server. Try again.' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <div className="email-confirm-actions">
        <button type="button" className="btn btn-secondary" onClick={resend} disabled={busy !== null}>
          <Send size={16} aria-hidden="true" />
          {busy === 'resend' ? 'Sending…' : 'Resend email'}
        </button>
        <button type="button" className="btn btn-secondary" onClick={check} disabled={busy !== null}>
          <RefreshCw size={16} aria-hidden="true" />
          {busy === 'check' ? 'Checking…' : "I've confirmed"}
        </button>
      </div>
      {message && (
        <p className={`email-confirm-msg ${message.ok ? 'is-ok' : ''}`} role="status">
          {message.text}
        </p>
      )}
    </>
  );
};

/** Shown above every section while the account is unconfirmed. */
export const EmailConfirmationBanner: React.FC = () => {
  const { user } = useAuth();
  if (user?.emailVerified !== false) return null;
  return (
    <div className="email-confirm-banner">
      <Banner variant="info" title="Confirm your email">
        <span>
          We sent a confirmation link to <strong>{user.email}</strong>. Open it to unlock your vault and sharing.
          Check your spam folder if you don't see it.
        </span>
        <ConfirmEmailActions />
      </Banner>
    </div>
  );
};

/** Takes the place of the vault and sharing views until the email is confirmed. */
export const EmailConfirmationGate: React.FC = () => {
  const { user } = useAuth();
  return (
    <div className="panel-card email-confirm-gate">
      <MailCheck size={44} aria-hidden="true" className="email-confirm-icon" />
      <h2 className="panel-title">Confirm your email to use the vault</h2>
      <p className="panel-subtitle">
        Open the link we sent to <strong>{user?.email}</strong>. Until then you can still encrypt and decrypt files
        on this device; storing them in your vault and sharing them needs a confirmed email.
      </p>
      <ConfirmEmailActions />
    </div>
  );
};
