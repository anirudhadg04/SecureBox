import { getDatabase } from './db.js';
import { canSendMail, getAppBaseUrl, MailMessage, sendMail } from './mailer.js';
import { keepAlive } from './audit.js';

/**
 * Best-effort security notifications. Never blocks or fails the request that triggered them, and
 * does nothing when no mail transport is configured. They contain no secrets or document names:
 * only what happened, and how to undo it.
 */
export type SecurityEvent = 'vault_reset' | 'vault_restored' | 'vault_resealed' | 'recovery_kit_replaced' | 'password_reset';

const UNDO = 'If this was not you: sign in, open Security & recovery, and restore the previous state (kept for 7 days). Then change your password.';

const COPY: Record<SecurityEvent, { subject: string; body: string; undo: boolean }> = {
  vault_reset: {
    subject: 'Your SecureBox vault was cleared',
    body: 'Your vault was cleared with "Delete my vault and start over". The previous vault is kept for 7 days and can be restored.',
    undo: true,
  },
  vault_restored: {
    subject: 'A SecureBox restore point was used',
    body: 'A previous state of your vault keys or documents was restored. The state it replaced is kept for 7 days.',
    undo: true,
  },
  vault_resealed: {
    subject: 'Your SecureBox vault was unlocked with a recovery method',
    body: 'Your vault was restored with a recovery code or your previous password, and is now protected by your current password.',
    undo: true,
  },
  recovery_kit_replaced: {
    subject: 'Your SecureBox recovery code changed',
    body: 'Your recovery code was replaced or removed, so the old code no longer works. The old one can be brought back for 7 days.',
    undo: true,
  },
  password_reset: {
    subject: 'Your SecureBox password was reset',
    body: 'The password for your account was changed using a reset link.',
    undo: false,
  },
};

export function buildSecurityEmail(to: string, event: SecurityEvent, when = new Date()): MailMessage {
  const c = COPY[event];
  const link = getAppBaseUrl();
  const lines = [c.body, '', `When: ${when.toUTCString()}`, '', c.undo ? UNDO : 'If this was not you, reset your password again right away and check Security & recovery.', '', link];
  const esc = (t: string) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const html = `<!DOCTYPE html>
<html><body style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#f5f6f8;padding:24px;color:#1f2933">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:8px;padding:28px">
    <h2 style="margin-top:0">${esc(c.subject)}</h2>
    <p>${esc(c.body)}</p>
    <p style="font-size:13px;color:#52606d">When: ${esc(when.toUTCString())}</p>
    <p style="font-size:13px;color:#52606d">${esc(c.undo ? UNDO : 'If this was not you, reset your password again right away and check Security & recovery.')}</p>
    <p><a href="${esc(link)}">${esc(link)}</a></p>
  </div>
</body></html>`;
  return { to, subject: c.subject, text: lines.join('\n'), html };
}

export function notifySecurityEvent(userId: string, event: SecurityEvent): void {
  if (!canSendMail()) return;
  const send = (async () => {
    const row = (await getDatabase().prepare(`SELECT email FROM users WHERE id = ?`).get(userId)) as { email: string } | undefined;
    if (!row) return;
    await sendMail(buildSecurityEmail(row.email, event));
  })().catch((err) => {
    console.error(`[notify] could not send ${event} email:`, err instanceof Error ? err.message : err);
  });
  keepAlive(send);
}
