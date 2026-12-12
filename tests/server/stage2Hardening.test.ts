import { describe, expect, it, beforeAll, afterAll, afterEach } from 'vitest';
import { loginBody, registrationBody, resetBody, v2Registration } from '../helpers/v2Auth';
import type { Server } from 'http';
import type { Request, Response } from 'express';
import { createApp } from '../../server';
import { getDatabase } from '../../server/db';
import { setMailSenderForTesting } from '../../server/mailer';
import { recordAuditLog, sanitizeAuditDetails } from '../../server/audit';
import {
  createRateLimiter,
  getRateLimitStoreSize,
  resetRateLimitStore,
  sweepRateLimitStore,
  RATE_LIMIT_MAX_ENTRIES,
} from '../../server/middleware';

const PASSWORD = 'Stage2Password!42';
const b64 = (len: number) => Buffer.alloc(len, 9).toString('base64');
const kekEnvelope = () => JSON.stringify({ v: 1, alg: 'AES-256-GCM', iv: b64(12), ct: b64(48) });

interface Session {
  userId: string;
  username: string;
  cookie: string;
  csrf: string;
}

type AuditRow = { action: string; status: string; resource_id: string | null; details: string | null; ip_address: string | null };

/** Audit writes are fire-and-forget (they never delay a response), so wait for them to settle. */
async function auditRowsFor(userId: string): Promise<AuditRow[]> {
  let rows = await readAuditRows(userId);
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 100));
    const again = await readAuditRows(userId);
    if (again.length === rows.length) return again;
    rows = again;
  }
  return rows;
}

async function readAuditRows(userId: string): Promise<AuditRow[]> {
  return (await getDatabase()
    .prepare(`SELECT action, status, resource_id, details, ip_address FROM audit_logs WHERE user_id = ? ORDER BY created_at, rowid`)
    .all(userId)) as AuditRow[];
}

describe('Stage 2: audit logging & backend hardening', () => {
  let server: Server;
  let baseUrl: string;

  beforeAll(() => {
    resetRateLimitStore();
    server = createApp().listen(0);
    baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
  });

  afterAll(() => {
    server?.close();
  });

  async function register(prefix: string): Promise<Session> {
    const username = `${prefix}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
    const res = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(registrationBody(username, `${username}@test.example`, await v2Registration(PASSWORD))),
    });
    expect(res.status).toBe(201);
    const body = await res.json();
    const cookie = res.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
    return { userId: body.user.id, username, cookie, csrf: body.csrfToken };
  }

  function authed(s: Session, method: string, body?: unknown): RequestInit {
    return {
      method,
      headers: { 'Content-Type': 'application/json', Cookie: s.cookie, 'X-SecureBox-CSRF': s.csrf },
      body: body === undefined ? undefined : JSON.stringify(body),
    };
  }

  it('records audit rows for auth, document and sharing actions without leaking secrets', async () => {
    const owner = await register('s2owner');
    const recipient = await register('s2recip');

    // Failed login (wrong password, sent the v2 way) then successful login
    const bad = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(await loginBody(baseUrl, owner.username, 'wrong-password-xyz')),
    });
    expect(bad.status).toBe(401);
    const good = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(await loginBody(baseUrl, owner.username, PASSWORD)),
    });
    expect(good.status).toBe(200);

    // Keypair publish
    const kp = await fetch(
      `${baseUrl}/api/sharing/keypair`,
      authed(owner, 'POST', { publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' }, encryptedPrivateKey: kekEnvelope() })
    );
    expect(kp.status).toBe(200);

    // Upload, download
    const wrapped = kekEnvelope();
    const up = await fetch(
      `${baseUrl}/api/documents`,
      authed(owner, 'POST', {
        name: 'audit.txt',
        ciphertextBase64: Buffer.from('ciphertext-bytes').toString('base64'),
        plaintextSize: 5,
        formatVersion: 1,
        wrappedKeyOwner: wrapped,
      })
    );
    expect(up.status).toBe(201);
    const docId = (await up.json()).id as string;
    const dl = await fetch(`${baseUrl}/api/documents/${docId}/download`, authed(owner, 'GET'));
    expect(dl.status).toBe(200);
    await dl.arrayBuffer();

    // Recipient publishes a keypair (v1), then owner shares to that key version and revokes
    const recipKp = await fetch(
      `${baseUrl}/api/sharing/keypair`,
      authed(recipient, 'POST', { publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'rx', y: 'ry' }, encryptedPrivateKey: kekEnvelope() })
    );
    expect(recipKp.status).toBe(200);
    const share = await fetch(
      `${baseUrl}/api/sharing/share`,
      authed(owner, 'POST', {
        documentId: docId,
        recipientUsername: recipient.username,
        wrappedKeyRecipient: 'opaque-wrapped-key',
        ephemeralPublicKeyJwk: { kty: 'EC' },
        recipientKeyVersion: 1,
      })
    );
    expect(share.status).toBe(201);
    const shareId = (await share.json()).shareId as string;
    const revoke = await fetch(`${baseUrl}/api/sharing/revoke`, authed(owner, 'POST', { shareId }));
    expect(revoke.status).toBe(200);

    // Recipient tries to delete owner's doc -> denied
    const denied = await fetch(`${baseUrl}/api/documents/${docId}`, authed(recipient, 'DELETE'));
    expect(denied.status).toBe(404);

    // Owner deletes, then logs out
    const del = await fetch(`${baseUrl}/api/documents/${docId}`, authed(owner, 'DELETE'));
    expect(del.status).toBe(200);
    const out = await fetch(`${baseUrl}/api/auth/logout`, authed(owner, 'POST'));
    expect(out.status).toBe(200);

    const ownerRows = await auditRowsFor(owner.userId);
    const actions = ownerRows.map((r) => `${r.action}:${r.status}`);
    expect(actions).toEqual([
      'auth.register:success',
      'auth.login:failure',
      'auth.login:success',
      'sharing.keypair_publish:success',
      'document.upload:success',
      'document.download:success',
      'sharing.share:success',
      'sharing.revoke:success',
      'document.delete:success',
      'auth.logout:success',
    ]);
    expect(JSON.parse(ownerRows[1].details!)).toEqual({ reason: 'bad_password' });
    expect(ownerRows.every((r) => r.ip_address)).toBe(true);

    const recipientRows = await auditRowsFor(recipient.userId);
    expect(recipientRows.map((r) => `${r.action}:${r.status}`)).toContain('document.delete:denied');

    // No secret material anywhere in the audit trail for these users
    const allText = JSON.stringify([...ownerRows, ...recipientRows]);
    const sessionToken = owner.cookie.split('=')[1];
    for (const secret of [PASSWORD, owner.csrf, sessionToken, wrapped, 'opaque-wrapped-key', JSON.parse(wrapped).ct]) {
      expect(allText).not.toContain(secret);
    }
  });

  it('audits password reset requests and resets', async () => {
    const user = await register('s2reset');
    const prevFlag = process.env.SECUREBOX_DEV_RESET_PREVIEW;
    process.env.SECUREBOX_DEV_RESET_PREVIEW = 'true';
    try {
      const fp = await fetch(`${baseUrl}/api/auth/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: `${user.username}@test.example` }),
      });
      const { devResetToken } = await fp.json();
      expect(typeof devResetToken).toBe('string');

      const rp = await fetch(`${baseUrl}/api/auth/reset-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(await resetBody(devResetToken, 'BrandNewPass!99')),
      });
      expect(rp.status).toBe(200);
      const reuse = await fetch(`${baseUrl}/api/auth/reset-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(await resetBody(devResetToken, 'AnotherPass!99')),
      });
      expect(reuse.status).toBe(400);

      const rows = (await auditRowsFor(user.userId)).map((r) => `${r.action}:${r.status}`);
      expect(rows).toEqual([
        'auth.register:success',
        'auth.password_reset_request:success',
        'auth.password_reset:success',
        'auth.password_reset:failure',
      ]);
      expect(JSON.stringify(await auditRowsFor(user.userId))).not.toContain(devResetToken);
    } finally {
      if (prevFlag === undefined) delete process.env.SECUREBOX_DEV_RESET_PREVIEW;
      else process.env.SECUREBOX_DEV_RESET_PREVIEW = prevFlag;
    }
  });

  describe('dev reset-token exposure gating', () => {
    const prevEnv = process.env.NODE_ENV;
    const prevFlag = process.env.SECUREBOX_DEV_RESET_PREVIEW;
    // Mail is available (a fake sender), so forgot-password runs its normal path in every case.
    beforeAll(() => setMailSenderForTesting(async () => {}));
    afterAll(() => setMailSenderForTesting(null));
    afterEach(() => {
      process.env.NODE_ENV = prevEnv;
      if (prevFlag === undefined) delete process.env.SECUREBOX_DEV_RESET_PREVIEW;
      else process.env.SECUREBOX_DEV_RESET_PREVIEW = prevFlag;
    });

    async function forgot(email: string) {
      const res = await fetch(`${baseUrl}/api/auth/forgot-password`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      });
      return res.json();
    }

    it.each([
      ['development', undefined, false],
      ['development', 'false', false],
      ['development', 'true', true],
      ['production', 'true', false],
      ['production', undefined, false],
    ])('NODE_ENV=%s flag=%s -> token returned: %s', async (env, flag, expected) => {
      const user = await register('s2gate');
      process.env.NODE_ENV = env;
      if (flag === undefined) delete process.env.SECUREBOX_DEV_RESET_PREVIEW;
      else process.env.SECUREBOX_DEV_RESET_PREVIEW = flag;
      const body = await forgot(`${user.username}@test.example`);
      expect('devResetToken' in body).toBe(expected);
      expect(body.message).toMatch(/If an account matches/);
    });
  });
});

describe('Stage 2: audit detail sanitization', () => {
  it('drops sensitive keys at any depth and truncates long strings', () => {
    const out = sanitizeAuditDetails({
      reason: 'ok',
      password: 'p',
      newPassword: 'p',
      csrfToken: 't',
      wrappedKeyOwner: 'k',
      encryptedPrivateKey: 'k',
      ciphertextBase64: 'c',
      nested: { sessionToken: 't', publicKeyJwk: { d: 'secret' }, fine: 1 },
      long: 'x'.repeat(1000),
    }) as Record<string, any>;
    expect(Object.keys(out).sort()).toEqual(['long', 'nested', 'reason']);
    expect(out.nested).toEqual({ fine: 1 });
    expect(out.long.length).toBeLessThanOrEqual(257);
  });

  it('never throws when the audit insert fails', async () => {
    const brokenDb = { prepare: () => { throw new Error('db down'); } } as any;
    await expect(recordAuditLog(brokenDb, { action: 'x', status: 'success' })).resolves.toBeUndefined();
  });
});

describe('Stage 2: bounded rate limiter', () => {
  const fakeReq = (ip: string) => ({ ip, path: '/login', socket: {} }) as unknown as Request;
  const fakeRes = () => {
    const res: any = { statusCode: 200 };
    res.status = (c: number) => { res.statusCode = c; return res; };
    res.json = () => res;
    return res as Response & { statusCode: number };
  };

  afterEach(() => resetRateLimitStore());

  it('never grows past the entry cap under IP spraying', () => {
    const limiter = createRateLimiter(60_000, 5);
    for (let i = 0; i < RATE_LIMIT_MAX_ENTRIES + 2_500; i++) {
      limiter(fakeReq(`10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`), fakeRes(), () => {});
    }
    expect(getRateLimitStoreSize()).toBeLessThanOrEqual(RATE_LIMIT_MAX_ENTRIES);
  });

  it('sweeps expired entries deterministically', () => {
    const limiter = createRateLimiter(1_000, 5);
    for (let i = 0; i < 50; i++) limiter(fakeReq(`192.0.2.${i}`), fakeRes(), () => {});
    expect(getRateLimitStoreSize()).toBe(50);
    expect(sweepRateLimitStore(Date.now())).toBe(0);
    expect(sweepRateLimitStore(Date.now() + 1_001)).toBe(50);
    expect(getRateLimitStoreSize()).toBe(0);
  });

  it('still enforces the limit for a live client', () => {
    const limiter = createRateLimiter(60_000, 2);
    const codes = [1, 2, 3].map(() => {
      const res = fakeRes();
      limiter(fakeReq('198.51.100.7'), res, () => {});
      return res.statusCode;
    });
    expect(codes).toEqual([200, 200, 429]);
  });
});

describe('Stage 2: production static serving under ESM', () => {
  it('builds the app with NODE_ENV=production without __dirname errors and keeps API routes reachable', async () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    let srv: Server | undefined;
    try {
      const app = createApp();
      srv = app.listen(0);
      const url = `http://127.0.0.1:${(srv.address() as any).port}`;

      const health = await fetch(`${url}/api/health`);
      expect(await health.json()).toEqual({ status: 'ok', service: 'SecureBox Backend' });

      // Non-API route goes to the SPA fallback: index.html if dist/ is built, otherwise a safe JSON 404.
      const spa = await fetch(`${url}/vault/some/deep/link`);
      const text = await spa.text();
      expect(text).not.toMatch(/__dirname|ReferenceError/);
      expect([200, 404]).toContain(spa.status);
    } finally {
      srv?.close();
      process.env.NODE_ENV = prev;
    }
  });
});
