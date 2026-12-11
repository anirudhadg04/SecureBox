import type { Request } from 'express';
import { getDatabase, type Db } from './db.js';
import { generateUuid } from './crypto.js';

export type AuditStatus = 'success' | 'failure' | 'denied';

export interface AuditEvent {
  userId?: string | null;
  action: string;
  resourceType?: string | null;
  resourceId?: string | null;
  ipAddress?: string | null;
  status: AuditStatus;
  details?: Record<string, unknown> | null;
}

/**
 * Field names that must never reach the audit log, matched case-insensitively
 * against every key at any depth of `details`.
 */
const SENSITIVE_KEY_PATTERN = /pass(word)?|token|secret|key|jwk|cipher|csrf|hash|salt|cookie|auth|envelope|iv$|^ct$|^d$/i;
const MAX_STRING_LENGTH = 256;
const MAX_DEPTH = 3;
const MAX_ENTRIES = 32;

/**
 * Produces a copy of `details` that is safe to persist: sensitive keys are
 * dropped (not masked, so their presence leaks nothing), strings are
 * truncated, and nesting / breadth are bounded.
 */
export function sanitizeAuditDetails(value: unknown, depth = 0): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') {
    return value.length > MAX_STRING_LENGTH ? `${value.slice(0, MAX_STRING_LENGTH)}…` : value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') return value;
  if (depth >= MAX_DEPTH) return '[truncated]';
  if (Array.isArray(value)) {
    return value.slice(0, MAX_ENTRIES).map((v) => sanitizeAuditDetails(v, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, MAX_ENTRIES)) {
      if (SENSITIVE_KEY_PATTERN.test(k)) continue;
      out[k] = sanitizeAuditDetails(v, depth + 1);
    }
    return out;
  }
  return null; // functions, symbols, bigints, buffers-as-objects are not logged
}

/**
 * Inserts one row into audit_logs. Never throws: an audit write failure must
 * not turn a successful user action into an error response.
 */
export async function recordAuditLog(db: Db, event: AuditEvent): Promise<void> {
  try {
    const details = event.details ? sanitizeAuditDetails(event.details) : null;
    await db.prepare(`
      INSERT INTO audit_logs (id, user_id, action, resource_type, resource_id, ip_address, status, details, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      generateUuid(),
      event.userId ?? null,
      event.action,
      event.resourceType ?? null,
      event.resourceId ?? null,
      event.ipAddress ?? null,
      event.status,
      details && Object.keys(details as object).length > 0 ? JSON.stringify(details) : null,
      Date.now()
    );
  } catch (err) {
    console.error('[SecureBox] Failed to write audit log entry:', event.action, err instanceof Error ? err.message : err);
  }
}

/**
 * Convenience wrapper that fills in the client IP and default DB from the request. Fire-and-forget
 * (the returned promise never rejects); on Vercel the write is registered with waitUntil so it
 * still completes after the response has been sent.
 */
export function audit(req: Request, event: Omit<AuditEvent, 'ipAddress'>): Promise<void> {
  const pending = recordAuditLog(getDatabase(), { ...event, ipAddress: clientIp(req) });
  keepAlive(pending);
  return pending;
}

/** Vercel's request context (what @vercel/functions' waitUntil uses); absent everywhere else. */
export function keepAlive(promise: Promise<unknown>): void {
  const ctx = (globalThis as Record<symbol, { get?: () => { waitUntil?: (p: Promise<unknown>) => void } } | undefined>)[
    Symbol.for('@vercel/request-context')
  ];
  ctx?.get?.()?.waitUntil?.(promise.catch(() => {}));
}

/** req.ip throws once the socket is gone (e.g. an aborted upload); auditing must still succeed. */
function clientIp(req: Request): string | null {
  try {
    return req.ip || req.socket?.remoteAddress || null;
  } catch {
    return null;
  }
}
