/**
 * Storage for serverless hosting (Vercel + Turso): files live in the database as chunks, every
 * request stays under the ~4.5 MB body limit, files uploaded only to be sent expire with their
 * shares, and periodic maintenance runs through a protected cron endpoint.
 */
import { describe, expect, it, beforeAll, afterAll, afterEach } from 'vitest';
import type { Server } from 'http';
import type { Request, Response } from 'express';
import { createHash, randomBytes } from 'crypto';
import { createApp } from '../../server';
import { getDatabase } from '../../server/db';
import { CHUNK_SIZE } from '../../server/blobstore';
import { createRateLimiter, resetRateLimitStore } from '../../server/middleware';
import { runMaintenance, SHARE_ONLY_GRACE_MS } from '../../server/retention';
import { exportKeyToJwk, wrapPrivateJwkWithKek } from '../../src/core/crypto/sharingKeyUtils';
import { registrationBody, v2Registration, vaultKek } from '../helpers/v2Auth';

const MiB = 1024 * 1024;
const DAY = 24 * 60 * 60 * 1000;
const kekEnvelope = () => JSON.stringify({ v: 1, alg: 'AES-256-GCM', iv: Buffer.alloc(12, 1).toString('base64'), ct: Buffer.alloc(48, 2).toString('base64') });

interface Session {
  userId: string;
  username: string;
  headers: Record<string, string>;
}

let server: Server;
let baseUrl: string;

async function signUp(prefix: string, opts: { keypair?: boolean } = {}): Promise<Session & { quota: number }> {
  const username = `${prefix}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  const reg = await v2Registration('ServerlessStore!77');
  const res = await fetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(registrationBody(username, `${username}@test.example`, reg)),
  });
  expect(res.status).toBe(201);
  const body = await res.json();
  const session = {
    userId: body.user.id as string,
    username,
    quota: body.user.storageQuotaBytes as number,
    headers: { Cookie: res.headers.getSetCookie().map((c) => c.split(';')[0]).join('; '), 'X-SecureBox-CSRF': body.csrfToken as string },
  };
  if (opts.keypair) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const kp = await fetch(`${baseUrl}/api/sharing/keypair`, {
      method: 'POST',
      headers: { ...session.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        publicKeyJwk: await exportKeyToJwk(pair.publicKey),
        encryptedPrivateKey: await wrapPrivateJwkWithKek(await exportKeyToJwk(pair.privateKey), await vaultKek(reg), session.userId),
      }),
    });
    expect(kp.ok).toBe(true);
  }
  return session;
}

/** A fake .sbox: the magic bytes, then random data. */
function sbox(size: number): Buffer {
  const buf = randomBytes(size);
  buf.write('SBOX', 0, 'ascii');
  return buf;
}

const json = (s: Session) => ({ ...s.headers, 'Content-Type': 'application/json' });
const raw = (s: Session) => ({ ...s.headers, 'Content-Type': 'application/octet-stream' });

async function startUpload(s: Session, totalSize: number, extra: Record<string, unknown> = {}) {
  return fetch(`${baseUrl}/api/documents/uploads`, {
    method: 'POST',
    headers: json(s),
    body: JSON.stringify({ name: 'report.pdf', wrappedKeyOwner: kekEnvelope(), plaintextSize: totalSize - 100, formatVersion: 3, totalSize, ...extra }),
  });
}

const putChunk = (s: Session, uploadId: string, seq: number, body: Buffer) =>
  fetch(`${baseUrl}/api/documents/uploads/${uploadId}/chunks/${seq}`, { method: 'PUT', headers: raw(s), body: new Uint8Array(body) });

/** Uploads a whole file through the chunked protocol; returns the document id. */
async function uploadFile(s: Session, data: Buffer, extra: Record<string, unknown> = {}): Promise<string> {
  const start = await startUpload(s, data.length, extra);
  expect(start.status).toBe(201);
  const { uploadId, chunkSize, chunkCount } = await start.json();
  for (let seq = 0; seq < chunkCount; seq++) {
    const res = await putChunk(s, uploadId, seq, data.subarray(seq * chunkSize, (seq + 1) * chunkSize));
    expect(res.status).toBe(200);
  }
  const done = await fetch(`${baseUrl}/api/documents/uploads/${uploadId}/complete`, { method: 'POST', headers: s.headers });
  expect(done.status).toBe(201);
  return (await done.json()).id;
}

async function download(s: Session, docId: string): Promise<Buffer> {
  const manifest = await (await fetch(`${baseUrl}/api/documents/${docId}/manifest`, { headers: s.headers })).json();
  const parts: Buffer[] = [];
  for (let seq = 0; seq < manifest.chunkCount; seq++) {
    const res = await fetch(`${baseUrl}/api/documents/${docId}/chunks/${seq}`, { headers: s.headers });
    expect(res.status).toBe(200);
    parts.push(Buffer.from(await res.arrayBuffer()));
  }
  return Buffer.concat(parts);
}

async function share(sender: Session, recipient: Session, documentId: string) {
  const res = await fetch(`${baseUrl}/api/sharing/share`, {
    method: 'POST',
    headers: json(sender),
    body: JSON.stringify({ documentId, recipientUsername: recipient.username, wrappedKeyRecipient: 'd3JhcHBlZA', ephemeralPublicKeyJwk: { kty: 'EC' }, recipientKeyVersion: 1 }),
  });
  expect(res.status).toBe(201);
  return res.json() as Promise<{ shareId?: string; id?: string; expiresAt: number }>;
}

beforeAll(() => {
  resetRateLimitStore();
  server = createApp().listen(0);
  baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
});
afterAll(() => server?.close());
afterEach(() => resetRateLimitStore());

describe('chunked upload and download (every request under the serverless body limit)', () => {
  it('round-trips a multi-chunk file byte for byte, with the server-side hash', async () => {
    const s = await signUp('chunk');
    const data = sbox(2 * CHUNK_SIZE + 12345);
    const id = await uploadFile(s, data);

    const list = await (await fetch(`${baseUrl}/api/documents`, { headers: s.headers })).json();
    const row = list.documents.find((d: any) => d.id === id);
    expect(row).toMatchObject({ ciphertext_size: data.length, sha256_ciphertext: createHash('sha256').update(data).digest('hex') });
    expect(list.usageBytes).toBe(data.length);

    const manifest = await (await fetch(`${baseUrl}/api/documents/${id}/manifest`, { headers: s.headers })).json();
    expect(manifest).toEqual({ size: data.length, chunkSize: CHUNK_SIZE, chunkCount: 3 });
    expect((await download(s, id)).equals(data)).toBe(true);
    // The single-response download still works for non-serverless deployments.
    const whole = Buffer.from(await (await fetch(`${baseUrl}/api/documents/${id}/download`, { headers: s.headers })).arrayBuffer());
    expect(whole.equals(data)).toBe(true);
    // Every chunk response is far below Vercel's 4.5 MB limit.
    expect(CHUNK_SIZE).toBeLessThan(4.5 * 1000 * 1000);
  }, 60_000);

  it('enforces order and size, accepts a retried chunk once, and rejects non-.sbox data', async () => {
    const s = await signUp('order');
    const data = sbox(CHUNK_SIZE + 500);
    const { uploadId } = await (await startUpload(s, data.length)).json();

    expect((await putChunk(s, uploadId, 1, data.subarray(CHUNK_SIZE))).status).toBe(409); // out of order
    expect((await putChunk(s, uploadId, 0, data.subarray(0, 1000))).status).toBe(400); // short non-final chunk
    const first = data.subarray(0, CHUNK_SIZE);
    expect((await putChunk(s, uploadId, 0, first)).status).toBe(200);
    const retry = await putChunk(s, uploadId, 0, first); // e.g. the response was lost
    expect(retry.status).toBe(200);
    expect((await retry.json()).duplicate).toBe(true);
    // Not complete yet.
    expect((await fetch(`${baseUrl}/api/documents/uploads/${uploadId}/complete`, { method: 'POST', headers: s.headers })).status).toBe(400);
    expect((await putChunk(s, uploadId, 1, Buffer.concat([data.subarray(CHUNK_SIZE), Buffer.alloc(10)]))).status).toBe(400); // past declared size
    expect((await putChunk(s, uploadId, 1, data.subarray(CHUNK_SIZE))).status).toBe(200);
    expect((await fetch(`${baseUrl}/api/documents/uploads/${uploadId}/complete`, { method: 'POST', headers: s.headers })).status).toBe(201);

    const plain = randomBytes(1000);
    const { uploadId: bad } = await (await startUpload(s, plain.length)).json();
    const res = await putChunk(s, bad, 0, plain);
    expect(res.status).toBe(400);
    expect((await res.json()).error).toMatch(/not a SecureBox/);
  }, 60_000);

  it('another account cannot write to, complete, or read someone else’s upload or file', async () => {
    const owner = await signUp('own');
    const other = await signUp('oth');
    const data = sbox(4000);
    const { uploadId } = await (await startUpload(owner, data.length)).json();
    expect((await putChunk(other, uploadId, 0, data)).status).toBe(404);
    expect((await putChunk(owner, uploadId, 0, data)).status).toBe(200);
    expect((await fetch(`${baseUrl}/api/documents/uploads/${uploadId}/complete`, { method: 'POST', headers: other.headers })).status).toBe(404);
    expect((await fetch(`${baseUrl}/api/documents/uploads/${uploadId}/complete`, { method: 'POST', headers: owner.headers })).status).toBe(201);
    expect((await fetch(`${baseUrl}/api/documents/${uploadId}/manifest`, { headers: other.headers })).status).toBe(404);
    expect((await fetch(`${baseUrl}/api/documents/${uploadId}/chunks/0`, { headers: other.headers })).status).toBe(404);
  });

  it('reserves declared sizes against the quota and limits uploads in flight', async () => {
    const s = await signUp('quota');
    expect((await startUpload(s, s.quota + 1)).status).toBe(413);
    const ids: string[] = [];
    for (let i = 0; i < 3; i++) {
      const res = await startUpload(s, 1000);
      expect(res.status).toBe(201);
      ids.push((await res.json()).uploadId);
    }
    expect((await startUpload(s, 1000)).status).toBe(429);
    // Abandoned uploads are discarded after a day, with their chunks.
    await putChunk(s, ids[0], 0, sbox(1000));
    await runMaintenance(Date.now() + 2 * DAY);
    const db = getDatabase();
    expect(((await db.prepare(`SELECT COUNT(*) AS n FROM pending_uploads WHERE owner_id = ?`).get(s.userId)) as { n: number }).n).toBe(0);
    expect(((await db.prepare(`SELECT COUNT(*) AS n FROM document_chunks WHERE document_id = ?`).get(ids[0])) as { n: number }).n).toBe(0);
  });
});

describe('sending files: share expiry and server-side cleanup', () => {
  it('a file uploaded only to send stays out of the vault and is deleted once its share expires', async () => {
    const alice = await signUp('salice');
    const bob = await signUp('sbob', { keypair: true });
    const data = sbox(3000);
    const id = await uploadFile(alice, data, { purpose: 'share' });

    const vault = await (await fetch(`${baseUrl}/api/documents`, { headers: alice.headers })).json();
    expect(vault.documents.map((d: any) => d.id)).not.toContain(id);
    expect(vault.usageBytes).toBe(data.length); // still counts toward the quota while it is stored

    const before = Date.now();
    const created = await share(alice, bob, id);
    expect(created.expiresAt).toBeGreaterThanOrEqual(before + 7 * DAY - 1000);
    expect(created.expiresAt).toBeLessThanOrEqual(Date.now() + 7 * DAY + 1000);

    const incoming = await (await fetch(`${baseUrl}/api/sharing/shared-with-me`, { headers: bob.headers })).json();
    expect(incoming.shares.map((x: any) => x.document_id)).toContain(id);
    expect((await download(bob, id)).equals(data)).toBe(true);

    // Seven days pass. (A minute back, not 1 ms: SQLite's clock can trail Node's by a few ms on Windows.)
    await getDatabase().prepare(`UPDATE document_shares SET expires_at = ? WHERE document_id = ?`).run(Date.now() - 60_000, id);
    expect((await (await fetch(`${baseUrl}/api/sharing/shared-with-me`, { headers: bob.headers })).json()).shares).toHaveLength(0);
    expect((await fetch(`${baseUrl}/api/documents/${id}/manifest`, { headers: bob.headers })).status).toBe(404);
    const outgoing = await (await fetch(`${baseUrl}/api/sharing/shared-by-me`, { headers: alice.headers })).json();
    expect(outgoing.shares.find((x: any) => x.document_id === id)).toMatchObject({ status: 'expired', share_only: 1 });

    const result = await runMaintenance(Date.now() + SHARE_ONLY_GRACE_MS + 1000);
    expect(result.expiredShares).toBeGreaterThanOrEqual(1);
    const db = getDatabase();
    expect(await db.prepare(`SELECT id FROM documents WHERE id = ?`).get(id)).toBeUndefined();
    expect(((await db.prepare(`SELECT COUNT(*) AS n FROM document_chunks WHERE document_id = ?`).get(id)) as { n: number }).n).toBe(0);
    expect((await (await fetch(`${baseUrl}/api/documents`, { headers: alice.headers })).json()).usageBytes).toBe(0);
  }, 60_000);

  it('a vault file outlives its expired share, and "keep" moves a sent file into the vault', async () => {
    const alice = await signUp('kalice');
    const bob = await signUp('kbob', { keypair: true });
    const vaultId = await uploadFile(alice, sbox(2000));
    const sentId = await uploadFile(alice, sbox(2000), { purpose: 'share' });
    await share(alice, bob, vaultId);
    await share(alice, bob, sentId);

    const keep = await fetch(`${baseUrl}/api/documents/${sentId}/keep`, { method: 'POST', headers: alice.headers });
    expect(keep.status).toBe(200);
    const vault = await (await fetch(`${baseUrl}/api/documents`, { headers: alice.headers })).json();
    expect(vault.documents.map((d: any) => d.id).sort()).toEqual([vaultId, sentId].sort());

    await getDatabase().prepare(`UPDATE document_shares SET expires_at = ? WHERE sender_id = ?`).run(Date.now() - 60_000, alice.userId);
    await runMaintenance(Date.now() + SHARE_ONLY_GRACE_MS + 1000);
    const after = await (await fetch(`${baseUrl}/api/documents`, { headers: alice.headers })).json();
    expect(after.documents.map((d: any) => d.id).sort()).toEqual([vaultId, sentId].sort());
    // Bob cannot keep Alice's file.
    expect((await fetch(`${baseUrl}/api/documents/${vaultId}/keep`, { method: 'POST', headers: bob.headers })).status).toBe(404);
  }, 60_000);

  it('a sent file that was never shared is cleaned up after the grace period, not before', async () => {
    const s = await signUp('orphan');
    const id = await uploadFile(s, sbox(1500), { purpose: 'share' });
    await runMaintenance(Date.now());
    expect(await getDatabase().prepare(`SELECT id FROM documents WHERE id = ?`).get(id)).toBeDefined();
    await runMaintenance(Date.now() + SHARE_ONLY_GRACE_MS + 1000);
    expect(await getDatabase().prepare(`SELECT id FROM documents WHERE id = ?`).get(id)).toBeUndefined();
  });
});

describe('deployment settings', () => {
  it('new accounts get a 25 MB quota unless USER_STORAGE_QUOTA_BYTES says otherwise', async () => {
    const prev = process.env.USER_STORAGE_QUOTA_BYTES;
    try {
      delete process.env.USER_STORAGE_QUOTA_BYTES;
      expect((await signUp('q25')).quota).toBe(25 * MiB);
      process.env.USER_STORAGE_QUOTA_BYTES = String(10 * MiB);
      expect((await signUp('q10')).quota).toBe(10 * MiB);
    } finally {
      process.env.USER_STORAGE_QUOTA_BYTES = prev;
    }
  });

  it('the maintenance cron endpoint requires CRON_SECRET', async () => {
    const prev = process.env.CRON_SECRET;
    try {
      delete process.env.CRON_SECRET;
      expect((await fetch(`${baseUrl}/api/cron/retention`)).status).toBe(401);
      process.env.CRON_SECRET = 'test-cron-secret-value';
      expect((await fetch(`${baseUrl}/api/cron/retention`)).status).toBe(401);
      expect((await fetch(`${baseUrl}/api/cron/retention`, { headers: { Authorization: 'Bearer wrong-secret-value!!' } })).status).toBe(401);
      const ok = await fetch(`${baseUrl}/api/cron/retention`, { headers: { Authorization: 'Bearer test-cron-secret-value' } });
      expect(ok.status).toBe(200);
      expect(await ok.json()).toMatchObject({ ok: true });
    } finally {
      if (prev === undefined) delete process.env.CRON_SECRET;
      else process.env.CRON_SECRET = prev;
    }
  });

  it('unknown API routes answer with JSON 404', async () => {
    const res = await fetch(`${baseUrl}/api/does-not-exist`);
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: 'Not found.' });
  });

  it('the database-backed rate limiter (used on serverless) shares counts and enforces the limit', async () => {
    const prev = process.env.RATE_LIMIT_STORE;
    process.env.RATE_LIMIT_STORE = 'db';
    try {
      const fakeReq = { ip: `203.0.113.${Math.floor(Math.random() * 200)}`, path: `/limit-${Date.now()}`, socket: {} } as unknown as Request;
      const hit = async (limiter: ReturnType<typeof createRateLimiter>) => {
        const res: any = { statusCode: 200, status(c: number) { res.statusCode = c; return res; }, json: () => res };
        let passed = false;
        await limiter(fakeReq, res as Response, () => { passed = true; });
        return passed ? 200 : res.statusCode;
      };
      // Two limiter instances stand in for two serverless instances: the count is shared.
      const a = createRateLimiter(60_000, 3);
      const b = createRateLimiter(60_000, 3);
      expect([await hit(a), await hit(b), await hit(a), await hit(b)]).toEqual([200, 200, 200, 429]);
      // Expired windows are cleaned up by maintenance.
      await runMaintenance(Date.now() + 61_000);
      expect(await hit(a)).toBe(200);
    } finally {
      if (prev === undefined) delete process.env.RATE_LIMIT_STORE;
      else process.env.RATE_LIMIT_STORE = prev;
    }
  });
});
