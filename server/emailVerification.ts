import type { NextFunction, Response } from 'express';
import { getDatabase, type Db } from './db.js';
import { generateSecureToken, generateUuid, hashToken } from './crypto.js';
import { buildVerificationEmail, canSendMail, sendMail } from './mailer.js';
import type { AuthenticatedRequest } from './middleware.js';

/**
 * Email confirmation. A new account gets a single-use link by email; until it is opened the
 * account can sign in and use the in-browser tools, but the vault and sharing are refused.
 *
 * Confirmation is only enforced when this deployment can actually send email. Without SMTP there
 * would be no way to confirm, so every account counts as confirmed rather than being locked out.
 * Only a hash of each token is stored, links expire after VERIFY_TTL_MS, and requesting a new link
 * retires the previous ones.
 */
export const VERIFY_TTL_MS = 24 * 60 * 60 * 1000;
export const RESEND_WINDOW_MS = 15 * 60 * 1000;
export const RESEND_MAX = 3;

export function verificationRequired(): boolean {
  return canSendMail();
}

/** Whether an account (by its users.email_verified_at) may use the vault. */
export function isEmailVerified(emailVerifiedAt: number | null | undefined): boolean {
  return emailVerifiedAt != null || !verificationRequired();
}

/**
 * Creates a fresh link for the user and emails it (fire-and-forget: SMTP latency must not slow the
 * request). Returns false when the per-account resend limit is reached or email cannot be sent.
 */
export async function issueVerification(db: Db, user: { id: string; email: string }, now = Date.now()): Promise<boolean> {
  if (!canSendMail()) return false;
  const rawToken = generateSecureToken();
  const issued = await db.transaction(async (tx) => {
    const recent = (await tx
      .prepare(`SELECT COUNT(*) AS n FROM email_verifications WHERE user_id = ? AND created_at > ?`)
      .get(user.id, now - RESEND_WINDOW_MS)) as { n: number };
    if (recent.n >= RESEND_MAX) return false;
    await tx.prepare(`UPDATE email_verifications SET used = 1 WHERE user_id = ? AND used = 0`).run(user.id);
    await tx
      .prepare(`INSERT INTO email_verifications (id, user_id, token_hash, expires_at, used, created_at) VALUES (?, ?, ?, ?, 0, ?)`)
      .run(generateUuid(), user.id, hashToken(rawToken), now + VERIFY_TTL_MS, now);
    return true;
  });
  if (!issued) return false;
  sendMail(buildVerificationEmail(user.email, rawToken, VERIFY_TTL_MS / (60 * 60 * 1000))).catch((err) => {
    console.error('[SecureBox] Failed to send confirmation email:', err instanceof Error ? err.message : 'unknown error');
  });
  return true;
}

/** Consumes a link. Returns the confirmed user's id, or null for an unknown, used or expired token. */
export async function confirmEmailToken(rawToken: string, now = Date.now()): Promise<string | null> {
  const db = getDatabase();
  return db.transaction(async (tx) => {
    const row = (await tx
      .prepare(`SELECT id, user_id FROM email_verifications WHERE token_hash = ? AND used = 0 AND expires_at > ?`)
      .get(hashToken(rawToken), now)) as { id: string; user_id: string } | undefined;
    if (!row) return null;
    await tx.prepare(`UPDATE email_verifications SET used = 1 WHERE user_id = ?`).run(row.user_id);
    await tx.prepare(`UPDATE users SET email_verified_at = COALESCE(email_verified_at, ?), updated_at = ? WHERE id = ?`).run(now, now, row.user_id);
    return row.user_id;
  });
}

/** Refuses vault and sharing requests from accounts whose email is not confirmed yet. */
export function requireVerifiedEmail(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (req.user && !req.user.emailVerified) {
    res.status(403).json({ error: 'Confirm your email address to use the vault. Check your inbox for the link, or resend it.', code: 'email_unverified' });
    return;
  }
  next();
}
