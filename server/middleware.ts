import { Request, Response, NextFunction } from 'express';
import { getDatabase } from './db.js';
import { hashToken } from './crypto.js';
import { isEmailVerified } from './emailVerification.js';

export interface AuthenticatedUser {
  id: string;
  username: string;
  email: string;
  role: string;
  storageQuotaBytes: number;
  /** False only while email confirmation is required and the link has not been opened yet. */
  emailVerified: boolean;
}

export interface AuthenticatedRequest extends Request {
  user?: AuthenticatedUser;
  sessionId?: string;
  csrfToken?: string;
}

const SESSION_COOKIE_NAME = 'sbox_session';
const SESSION_MAX_AGE_MS = 24 * 60 * 60 * 1000; // 24 hours

export async function sessionMiddleware(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  const token = req.cookies?.[SESSION_COOKIE_NAME];
  if (!token || typeof token !== 'string') {
    return next();
  }

  const tokenHash = hashToken(token);
  const db = getDatabase();

  const now = Date.now();
  const row = (await db.prepare(`
    SELECT s.id AS session_id, s.csrf_token, s.expires_at, u.id AS user_id, u.username, u.email, u.role, u.storage_quota_bytes, u.email_verified_at
    FROM sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.session_token_hash = ? AND s.expires_at > ?
  `).get(tokenHash, now)) as {
    session_id: string;
    csrf_token: string;
    expires_at: number;
    user_id: string;
    username: string;
    email: string;
    role: string;
    storage_quota_bytes: number;
    email_verified_at: number | null;
  } | undefined;

  if (!row) {
    // Session expired or invalid
    res.clearCookie(SESSION_COOKIE_NAME);
    return next();
  }

  // Update last active
  await db.prepare(`UPDATE sessions SET last_active_at = ? WHERE id = ?`).run(now, row.session_id);

  req.user = {
    id: row.user_id,
    username: row.username,
    email: row.email,
    role: row.role,
    storageQuotaBytes: row.storage_quota_bytes,
    emailVerified: isEmailVerified(row.email_verified_at),
  };
  req.sessionId = row.session_id;
  req.csrfToken = row.csrf_token;

  next();
}

/**
 * Enforces that user is authenticated with a valid session.
 */
export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  next();
}

/**
 * Enforces CSRF token protection on state-changing methods (POST, PUT, PATCH, DELETE).
 */
export function requireCsrf(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    return next();
  }

  const clientCsrfToken = req.headers['x-securebox-csrf'] || req.body?.csrfToken;
  if (!clientCsrfToken || !req.csrfToken || clientCsrfToken !== req.csrfToken) {
    res.status(403).json({ error: 'Invalid or missing CSRF token' });
    return;
  }

  next();
}

/**
 * Lightweight rate-limiting map in memory, bounded so that IP-spraying traffic
 * cannot grow it without limit:
 *  - expired entries are swept on a periodic timer and whenever the map hits capacity;
 *  - if it is still full after a sweep, the oldest entries (Map insertion order) are evicted.
 */
const rateLimitStore = new Map<string, { count: number; resetTime: number }>();
export const RATE_LIMIT_MAX_ENTRIES = 10_000;
const RATE_LIMIT_SWEEP_INTERVAL_MS = 60 * 1000;

/** Removes every expired entry. Returns the number removed. */
export function sweepRateLimitStore(now = Date.now()): number {
  let removed = 0;
  for (const [key, record] of rateLimitStore) {
    if (now > record.resetTime) {
      rateLimitStore.delete(key);
      removed++;
    }
  }
  return removed;
}

function ensureRateLimitCapacity(now: number): void {
  if (rateLimitStore.size < RATE_LIMIT_MAX_ENTRIES) return;
  sweepRateLimitStore(now);
  // Still full of live entries: evict oldest-inserted until there is room for one more.
  const iter = rateLimitStore.keys();
  while (rateLimitStore.size >= RATE_LIMIT_MAX_ENTRIES) {
    const oldest = iter.next();
    if (oldest.done) break;
    rateLimitStore.delete(oldest.value);
  }
}

export function getRateLimitStoreSize(): number {
  return rateLimitStore.size;
}

export function resetRateLimitStore(): void {
  rateLimitStore.clear();
}

// unref() so the sweeper never keeps the process (or a test runner) alive.
setInterval(() => sweepRateLimitStore(), RATE_LIMIT_SWEEP_INTERVAL_MS).unref();

/**
 * Serverless instances share no memory, so on Vercel (or with RATE_LIMIT_STORE=db) the counters
 * live in the database; elsewhere the bounded in-memory map above is used.
 */
export function rateLimitBackend(): 'db' | 'memory' {
  const configured = process.env.RATE_LIMIT_STORE;
  if (configured === 'db' || configured === 'memory') return configured;
  return process.env.VERCEL ? 'db' : 'memory';
}

/** Counts one hit in the shared table; returns the count in the current window. */
async function hitDbCounter(key: string, windowMs: number, now: number): Promise<number> {
  const row = (await getDatabase()
    .prepare(`
      INSERT INTO rate_limits (key, count, reset_at) VALUES (?, 1, ?)
      ON CONFLICT(key) DO UPDATE SET
        count = CASE WHEN rate_limits.reset_at <= ? THEN 1 ELSE rate_limits.count + 1 END,
        reset_at = CASE WHEN rate_limits.reset_at <= ? THEN excluded.reset_at ELSE rate_limits.reset_at END
      RETURNING count
    `)
    .get(key, now + windowMs, now, now)) as { count: number } | undefined;
  return row?.count ?? 1;
}

function hitMemoryCounter(key: string, windowMs: number, now: number): number {
  const record = rateLimitStore.get(key);
  if (!record || now > record.resetTime) {
    if (record) {
      // Re-insert so Map order reflects recency for oldest-first eviction.
      rateLimitStore.delete(key);
    } else {
      ensureRateLimitCapacity(now);
    }
    rateLimitStore.set(key, { count: 1, resetTime: now + windowMs });
    return 1;
  }
  record.count++;
  return record.count;
}

export function createRateLimiter(windowMs: number, maxRequests: number, message = 'Too many requests, please try again later.') {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const key = `${req.path}:${ip}`;
    const now = Date.now();

    let count: number;
    if (rateLimitBackend() === 'db') {
      try {
        count = await hitDbCounter(key, windowMs, now);
      } catch (err) {
        // Fail open on a storage hiccup rather than locking every user out; log it.
        console.error('[SecureBox] Rate limit store unavailable:', err instanceof Error ? err.message : err);
        count = 1;
      }
    } else {
      count = hitMemoryCounter(key, windowMs, now);
    }

    if (count > maxRequests) {
      res.status(429).json({ error: message });
      return;
    }
    next();
  };
}

export { SESSION_COOKIE_NAME, SESSION_MAX_AGE_MS };
