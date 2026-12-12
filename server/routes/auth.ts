import { Router, Response } from 'express';
import { getDatabase } from '../db.js';
import { generateSecureToken, generateUuid, hashPassword, hashToken, verifyPassword } from '../crypto.js';
import {
  AuthenticatedRequest,
  createRateLimiter,
  requireAuth,
  requireCsrf,
  SESSION_COOKIE_NAME,
  SESSION_MAX_AGE_MS,
} from '../middleware.js';
import { audit } from '../audit.js';
import { buildPasswordResetEmail, canSendMail, sendMail } from '../mailer.js';
import { notifySecurityEvent } from '../notify.js';
import { confirmEmailToken, isEmailVerified, issueVerification } from '../emailVerification.js';
import {
  decoyKdf,
  getKeyParams,
  isAuthKey,
  keyParamsFor,
  parseArgon2Params,
  parseVaultKeyWrap,
  verifyCredential,
  verifyUserCredential,
} from '../credentials.js';
import { defaultQuotaBytes } from '../retention.js';

export const authRouter = Router();

const RESET_TOKEN_TTL_MINUTES = 15;
const RESET_THROTTLE_WINDOW_MS = 15 * 60 * 1000;
const RESET_THROTTLE_MAX = 3;

// Rate limiter for auth attempts: max 10 requests per minute per IP
const authLimiter = createRateLimiter(60 * 1000, 10, 'Too many authentication attempts. Please wait a minute.');
// Pre-login is cheap and precedes every sign-in, so it gets its own, roomier budget.
const preloginLimiter = createRateLimiter(60 * 1000, 30, 'Too many requests. Please wait a minute.');

/**
 * The dev-only reset token preview requires BOTH a non-production NODE_ENV and an explicit opt-in flag.
 */
export function isDevResetPreviewEnabled(): boolean {
  return process.env.NODE_ENV !== 'production' && process.env.SECUREBOX_DEV_RESET_PREVIEW === 'true';
}

// Helper to set session cookie
function setSessionCookie(res: Response, token: string): void {
  const isProduction = process.env.NODE_ENV === 'production';
  const secure = process.env.COOKIE_SECURE !== undefined ? process.env.COOKIE_SECURE === 'true' : isProduction;
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    secure,
    sameSite: 'strict',
    maxAge: SESSION_MAX_AGE_MS,
    path: '/',
  });
}

/**
 * POST /api/auth/register   { username, email, authKey, kdf, vaultKeyWrap }
 * The password never reaches the server: the browser derives authKey (stored here as a PBKDF2
 * hash) and seals a fresh random vault key under a key that never leaves the browser. Password
 * length/strength rules are therefore enforced client-side.
 */
authRouter.post('/register', authLimiter, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const { username, email, authKey } = req.body ?? {};
  const kdf = parseArgon2Params(req.body?.kdf);
  const vaultKeyWrap = parseVaultKeyWrap(req.body?.vaultKeyWrap);

  if (!username || typeof username !== 'string' || username.trim().length < 3 || username.trim().length > 32) {
    res.status(400).json({ error: 'Username must be between 3 and 32 characters.' });
    return;
  }
  if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    res.status(400).json({ error: 'A valid email address is required.' });
    return;
  }
  if (!isAuthKey(authKey) || !kdf || !vaultKeyWrap) {
    res.status(400).json({ error: 'This version of the app is out of date. Reload the page and try again.' });
    return;
  }

  const cleanUsername = username.trim();
  const cleanEmail = email.trim().toLowerCase();
  const db = getDatabase();

  // Check unique username and email
  const existing = await db.prepare(`SELECT id FROM users WHERE username = ? OR email = ?`).get(cleanUsername, cleanEmail);
  if (existing) {
    // Generic response to prevent account enumeration
    audit(req, { action: 'auth.register', resourceType: 'user', status: 'failure', details: { reason: 'duplicate' } });
    res.status(400).json({ error: 'Username or email is already registered.' });
    return;
  }

  try {
    const { hash, salt } = await hashPassword(authKey);
    const userId = generateUuid();
    const now = Date.now();
    const quotaBytes = defaultQuotaBytes();

    await db.prepare(`
      INSERT INTO users (id, username, email, password_hash, password_salt, role, storage_quota_bytes, created_at, updated_at, auth_kdf, vault_key_wrap)
      VALUES (?, ?, ?, ?, ?, 'user', ?, ?, ?, ?, ?)
    `).run(userId, cleanUsername, cleanEmail, hash, salt, quotaBytes, now, now, JSON.stringify(kdf), JSON.stringify(vaultKeyWrap));

    // Create session
    const sessionToken = generateSecureToken();
    const tokenHash = hashToken(sessionToken);
    const csrfToken = generateSecureToken();
    const sessionId = generateUuid();

    await db.prepare(`
      INSERT INTO sessions (id, user_id, session_token_hash, csrf_token, expires_at, created_at, last_active_at, ip_address, user_agent)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sessionId,
      userId,
      tokenHash,
      csrfToken,
      now + SESSION_MAX_AGE_MS,
      now,
      now,
      req.ip || 'unknown',
      req.headers['user-agent'] || 'unknown'
    );

    setSessionCookie(res, sessionToken);
    audit(req, { userId, action: 'auth.register', resourceType: 'user', resourceId: userId, status: 'success' });

    // Confirmation link (only when this deployment can send email; see ../emailVerification).
    const verificationSent = await issueVerification(db, { id: userId, email: cleanEmail }, now).catch(() => false);

    res.status(201).json({
      user: {
        id: userId,
        username: cleanUsername,
        email: cleanEmail,
        role: 'user',
        storageQuotaBytes: quotaBytes,
        emailVerified: isEmailVerified(null),
      },
      verificationSent,
      csrfToken,
      keyParams: { authKdf: kdf, vaultKeyWrap },
    });
  } catch {
    audit(req, { action: 'auth.register', resourceType: 'user', status: 'failure', details: { reason: 'server_error' } });
    res.status(500).json({ error: 'Failed to create user account.' });
  }
});

/**
 * POST /api/auth/prelogin   { identifier } -> { kdf }
 * The Argon2id parameters the browser needs to derive authKey before signing in. Unknown
 * identifiers get stable decoy parameters, so this does not reveal which accounts exist.
 * Accounts not yet upgraded answer { algorithm: 'legacy' } until their next sign-in.
 */
authRouter.post('/prelogin', preloginLimiter, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const identifier = typeof req.body?.identifier === 'string' ? req.body.identifier.trim().toLowerCase() : '';
  if (!identifier || identifier.length > 320) {
    res.status(400).json({ error: 'Identifier required.' });
    return;
  }
  const row = await getDatabase()
    .prepare(`SELECT auth_kdf FROM users WHERE lower(username) = ? OR lower(email) = ?`)
    .get(identifier, identifier) as { auth_kdf: string | null } | undefined;
  if (!row) {
    res.json({ kdf: await decoyKdf(identifier) });
    return;
  }
  res.json({ kdf: row.auth_kdf ? JSON.parse(row.auth_kdf) : { algorithm: 'legacy' } });
});

/**
 * POST /api/auth/login   { identifier, authKey }   (legacy accounts: { identifier, password })
 */
authRouter.post('/login', authLimiter, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const { identifier, authKey, password } = req.body ?? {};
  const credential = isAuthKey(authKey) ? authKey : typeof password === 'string' && password ? password : null;

  if (!identifier || typeof identifier !== 'string' || !credential) {
    res.status(400).json({ error: 'Invalid credentials.' });
    return;
  }

  const cleanIdentifier = identifier.trim().toLowerCase();
  const db = getDatabase();

  try {
    const user = await db.prepare(`
      SELECT id, username, email, password_hash, password_salt, role, storage_quota_bytes, auth_kdf, vault_key_wrap, email_verified_at
      FROM users
      WHERE lower(username) = ? OR lower(email) = ?
    `).get(cleanIdentifier, cleanIdentifier) as {
      id: string;
      username: string;
      email: string;
      password_hash: string;
      password_salt: string;
      role: string;
      storage_quota_bytes: number;
      auth_kdf: string | null;
      vault_key_wrap: string | null;
      email_verified_at: number | null;
    } | undefined;

    if (!user) {
      // Always perform a dummy comparison to mitigate timing attacks
      await verifyPassword(credential, '00'.repeat(32), '00'.repeat(64));
      audit(req, { action: 'auth.login', resourceType: 'user', status: 'failure', details: { reason: 'unknown_account' } });
      res.status(401).json({ error: 'Invalid username/email or password.' });
      return;
    }

    // Upgraded accounts accept only authKey; a raw password is accepted only by legacy accounts.
    const isValid = await verifyCredential(user, { authKey, password });
    if (!isValid) {
      audit(req, { userId: user.id, action: 'auth.login', resourceType: 'user', resourceId: user.id, status: 'failure', details: { reason: 'bad_password' } });
      res.status(401).json({ error: 'Invalid username/email or password.' });
      return;
    }

    // Rotate session: generate fresh session token & CSRF token
    const sessionToken = generateSecureToken();
    const tokenHash = hashToken(sessionToken);
    const csrfToken = generateSecureToken();
    const sessionId = generateUuid();
    const now = Date.now();

    await db.prepare(`
      INSERT INTO sessions (id, user_id, session_token_hash, csrf_token, expires_at, created_at, last_active_at, ip_address, user_agent)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      sessionId,
      user.id,
      tokenHash,
      csrfToken,
      now + SESSION_MAX_AGE_MS,
      now,
      now,
      req.ip || 'unknown',
      req.headers['user-agent'] || 'unknown'
    );

    setSessionCookie(res, sessionToken);
    audit(req, { userId: user.id, action: 'auth.login', resourceType: 'session', resourceId: sessionId, status: 'success' });

    res.json({
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        storageQuotaBytes: user.storage_quota_bytes,
        emailVerified: isEmailVerified(user.email_verified_at),
      },
      csrfToken,
      keyParams: keyParamsFor(user),
    });
  } catch {
    res.status(500).json({ error: 'Internal authentication error. Please try again later.' });
  }
});

/**
 * POST /api/auth/logout
 */
authRouter.post('/logout', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  if (req.sessionId) {
    const db = getDatabase();
    await db.prepare(`DELETE FROM sessions WHERE id = ?`).run(req.sessionId);
  }
  audit(req, { userId: req.user!.id, action: 'auth.logout', resourceType: 'session', resourceId: req.sessionId ?? null, status: 'success' });
  res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
  res.json({ message: 'Logged out successfully.' });
});

/**
 * POST /api/auth/verify-password
 * Confirms the signed-in user's current password without creating a session. The client calls
 * this before irreversible key operations (recovery re-key, recovery-kit creation) so that a
 * mistyped password can never re-wrap the vault under a KEK nobody can reproduce.
 */
authRouter.post('/verify-password', authLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  // { authKey } for upgraded accounts, { password } for legacy ones.
  const ok = await verifyUserCredential(req.user!.id, req.body);
  audit(req, { userId: req.user!.id, action: 'auth.verify_password', resourceType: 'user', resourceId: req.user!.id, status: ok ? 'success' : 'failure' });
  if (!ok) {
    // 403, not 401: a wrong re-entered password must not trip the client's session-expiry teardown.
    res.status(403).json({ error: 'Incorrect password.' });
    return;
  }
  res.json({ ok: true });
});

/**
 * GET /api/auth/key-params -> { authKdf, vaultKeyWrap }
 * What the browser needs to unlock the vault after a reload. Neither value is secret: the wrap
 * opens only with a key derived in the browser from the password.
 */
authRouter.get('/key-params', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  res.json(await getKeyParams(req.user!.id));
});

/**
 * POST /api/auth/upgrade-auth   { password, authKey, kdf }
 * One-time move of a legacy account to v2 credentials, at its first sign-in after the update.
 * Verifies the legacy password, then stores a hash of authKey; from then on the raw password
 * is refused everywhere. Vault keys are moved separately (POST /api/recovery/rekey).
 */
authRouter.post('/upgrade-auth', authLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const { authKey } = req.body ?? {};
  const kdf = parseArgon2Params(req.body?.kdf);
  if (!isAuthKey(authKey) || !kdf) {
    res.status(400).json({ error: 'Invalid upgrade request.' });
    return;
  }
  const db = getDatabase();
  const row = await db.prepare(`SELECT password_hash, password_salt, auth_kdf FROM users WHERE id = ?`).get(userId) as
    | { password_hash: string; password_salt: string; auth_kdf: string | null }
    | undefined;
  if (!row || row.auth_kdf) {
    res.status(409).json({ error: 'This account already uses the current sign-in method.' });
    return;
  }
  if (!(await verifyCredential(row, { password: req.body?.password }))) {
    audit(req, { userId, action: 'auth.upgrade', resourceType: 'user', resourceId: userId, status: 'denied', details: { reason: 'bad_password' } });
    res.status(403).json({ error: 'Incorrect password.' });
    return;
  }
  const { hash, salt } = await hashPassword(authKey);
  const changed = (await db
    .prepare(`UPDATE users SET password_hash = ?, password_salt = ?, auth_kdf = ?, updated_at = ? WHERE id = ? AND auth_kdf IS NULL`)
    .run(hash, salt, JSON.stringify(kdf), Date.now(), userId)).changes;
  if (!changed) {
    res.status(409).json({ error: 'This account already uses the current sign-in method.' });
    return;
  }
  audit(req, { userId, action: 'auth.upgrade', resourceType: 'user', resourceId: userId, status: 'success' });
  res.json(await getKeyParams(userId));
});

/**
 * GET /api/auth/me
 */
authRouter.get('/me', async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  if (!req.user) {
    res.status(401).json({ user: null });
    return;
  }
  res.json({
    user: req.user,
    csrfToken: req.csrfToken,
  });
});

/**
 * POST /api/auth/verify-email   { token }
 * Opens a confirmation link. Works without a session (the link may be opened on another device).
 */
authRouter.post('/verify-email', authLimiter, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const token = req.body?.token;
  if (typeof token !== 'string' || token.length < 16 || token.length > 256) {
    res.status(400).json({ error: 'This confirmation link is invalid.' });
    return;
  }
  const userId = await confirmEmailToken(token);
  if (!userId) {
    audit(req, { action: 'auth.email_verify', resourceType: 'user', status: 'failure', details: { reason: 'invalid_or_expired' } });
    res.status(400).json({ error: 'This confirmation link is invalid or has expired. Sign in and send a new one.' });
    return;
  }
  audit(req, { userId, action: 'auth.email_verify', resourceType: 'user', resourceId: userId, status: 'success' });
  res.json({ message: 'Email confirmed. Your vault is ready.' });
});

/**
 * POST /api/auth/resend-verification
 * Sends a fresh confirmation link to the signed-in account (limited per account).
 */
authRouter.post('/resend-verification', authLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const user = req.user!;
  if (user.emailVerified) {
    res.json({ message: 'Your email is already confirmed.', alreadyVerified: true });
    return;
  }
  const sent = await issueVerification(getDatabase(), { id: user.id, email: user.email });
  if (!sent) {
    res.status(429).json({ error: 'Too many confirmation emails. Please wait 15 minutes and try again.' });
    return;
  }
  audit(req, { userId: user.id, action: 'auth.email_verify_resend', resourceType: 'user', resourceId: user.id, status: 'success' });
  res.json({ message: `A new confirmation link was sent to ${user.email}.` });
});

/** Whether this deployment can deliver password-reset links (SMTP set up, or the dev preview). */
export function passwordResetAvailable(): boolean {
  return canSendMail() || isDevResetPreviewEnabled();
}

/**
 * GET /api/auth/capabilities
 * Deployment-wide features the sign-in screens depend on. Says nothing about any account.
 */
authRouter.get('/capabilities', (_req: AuthenticatedRequest, res: Response): void => {
  res.json({ passwordResetEmail: passwordResetAvailable() });
});

/**
 * POST /api/auth/forgot-password
 */
authRouter.post('/forgot-password', authLimiter, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  // Without a way to deliver the link, say so instead of claiming an email was sent. This depends
  // only on server configuration (checked before any lookup), so it reveals nothing about accounts.
  if (!passwordResetAvailable()) {
    res.status(503).json({ error: "Password reset by email isn't set up on this site yet. Contact the site administrator." });
    return;
  }

  const { email } = req.body;
  // Always return identical generic success message to prevent account enumeration
  const genericSuccess = 'If an account matches that email, a password reset link has been sent to it.';

  if (!email || typeof email !== 'string') {
    res.json({ message: genericSuccess });
    return;
  }

  const cleanEmail = email.trim().toLowerCase();
  const db = getDatabase();
  const user = await db.prepare(`SELECT id, email FROM users WHERE lower(email) = ?`).get(cleanEmail) as
    | { id: string; email: string }
    | undefined;

  if (user) {
    const now = Date.now();

    const rawResetToken = generateSecureToken();
    const tokenHash = hashToken(rawResetToken);
    const resetId = generateUuid();
    const expiresAt = now + RESET_TOKEN_TTL_MINUTES * 60 * 1000;

    const issued = await db.transaction(async (db) => {
      // Per-account throttle so the endpoint can't be used to flood someone's inbox from many IPs.
      // Checked in the same transaction as the insert, so simultaneous requests cannot all pass.
      const recent = (await db
        .prepare(`SELECT COUNT(*) AS n FROM password_resets WHERE user_id = ? AND created_at > ?`)
        .get(user.id, now - RESET_THROTTLE_WINDOW_MS)) as { n: number };
      if (recent.n >= RESET_THROTTLE_MAX) return false;
      // Only the newest link is valid: retire any earlier unused tokens for this account.
      await db.prepare(`UPDATE password_resets SET used = 1 WHERE user_id = ? AND used = 0`).run(user.id);
      await db.prepare(`
        INSERT INTO password_resets (id, user_id, token_hash, expires_at, used, created_at)
        VALUES (?, ?, ?, ?, 0, ?)
      `).run(resetId, user.id, tokenHash, expiresAt, now);
      return true;
    });
    if (!issued) {
      audit(req, { userId: user.id, action: 'auth.password_reset_request', resourceType: 'user', resourceId: user.id, status: 'failure', details: { reason: 'throttled' } });
      res.json({ message: genericSuccess });
      return;
    }

    audit(req, { userId: user.id, action: 'auth.password_reset_request', resourceType: 'user', resourceId: user.id, status: 'success' });

    // Fire-and-forget: awaiting SMTP would make "account exists" responses measurably slower.
    if (canSendMail()) {
      sendMail(buildPasswordResetEmail(user.email, rawResetToken, RESET_TOKEN_TTL_MINUTES)).catch((err) => {
        console.error('[SecureBox] Failed to send password reset email:', err instanceof Error ? err.message : 'unknown error');
      });
    } else {
      console.warn('[SecureBox] Password reset requested but SMTP is not configured (set SMTP_* in .env). No email sent.');
    }

    // Without an email transport, local development can opt in to receiving the token in the response.
    // Never in production, and never unless explicitly enabled.
    if (isDevResetPreviewEnabled()) {
      res.json({ message: genericSuccess, devResetToken: rawResetToken });
      return;
    }
  } else {
    audit(req, { action: 'auth.password_reset_request', resourceType: 'user', status: 'failure', details: { reason: 'unknown_account' } });
  }

  res.json({ message: genericSuccess });
});

/**
 * POST /api/auth/reset-password   { token, authKey, kdf }
 * Sets new v2 credentials derived in the browser from the new password. The vault key wrap is
 * left alone: it is sealed under the old password, and only the user's recovery code or old
 * password can move it to the new one.
 */
authRouter.post('/reset-password', authLimiter, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const { token, authKey } = req.body ?? {};
  const kdf = parseArgon2Params(req.body?.kdf);

  if (!token || typeof token !== 'string' || !isAuthKey(authKey) || !kdf) {
    res.status(400).json({ error: 'Valid reset token and new password required.' });
    return;
  }

  const tokenHash = hashToken(token);
  const db = getDatabase();
  const now = Date.now();

  const reset = await db.prepare(`
    SELECT id, user_id, expires_at, used FROM password_resets WHERE token_hash = ?
  `).get(tokenHash) as { id: string; user_id: string; expires_at: number; used: number } | undefined;

  if (!reset || reset.used === 1 || now > reset.expires_at) {
    audit(req, { userId: reset?.user_id ?? null, action: 'auth.password_reset', resourceType: 'user', resourceId: reset?.user_id ?? null, status: 'failure', details: { reason: !reset ? 'unknown_token' : reset.used === 1 ? 'token_used' : 'token_expired' } });
    res.status(400).json({ error: 'Reset token is invalid, expired, or already used.' });
    return;
  }

  try {
    const { hash, salt } = await hashPassword(authKey);

    // Update credentials, mark token used, invalidate all active sessions
    await db.transaction(async (db) => {
      await db.prepare(`UPDATE users SET password_hash = ?, password_salt = ?, auth_kdf = ?, updated_at = ? WHERE id = ?`).run(
        hash,
        salt,
        JSON.stringify(kdf),
        now,
        reset.user_id
      );
      await db.prepare(`UPDATE password_resets SET used = 1 WHERE id = ?`).run(reset.id);
      await db.prepare(`DELETE FROM sessions WHERE user_id = ?`).run(reset.user_id);
    });
    audit(req, { userId: reset.user_id, action: 'auth.password_reset', resourceType: 'user', resourceId: reset.user_id, status: 'success' });
    notifySecurityEvent(reset.user_id, 'password_reset');

    res.json({
      message: 'Password has been reset successfully. Please log in with your new password.',
      zeroKnowledgeWarning:
        'Zero-knowledge notice: Keys wrapped with your previous password cannot be decrypted with the new password unless you have a recovery backup.',
    });
  } catch {
    audit(req, { userId: reset.user_id, action: 'auth.password_reset', resourceType: 'user', resourceId: reset.user_id, status: 'failure', details: { reason: 'server_error' } });
    res.status(500).json({ error: 'Failed to reset password.' });
  }
});
