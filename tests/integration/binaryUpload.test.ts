import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { registrationBody, v2Registration, vaultKek } from '../helpers/v2Auth';
import type { Server } from 'http';
import { createHash } from 'crypto';
import { createApp } from '../../server';
import { getDatabase } from '../../server/db';
import { resetRateLimitStore } from '../../server/middleware';
import { encryptFileChunked, decryptFileChunked } from '../../src/core/envelope/chunkedEnvelope';
import { wrapOwnerKeyWithKek, unwrapOwnerKeyWithKek } from '../../src/core/crypto/sharingKeyUtils';
import { exportKeyToHex, parseKeyFromInput } from '../../src/core/crypto/keyUtils';

const MiB = 1024 * 1024;

describe('Stage 4: streaming binary uploads beyond the 50 MB JSON limit', () => {
  let server: Server;
  let baseUrl: string;
  let session: { userId: string; cookie: string; csrf: string; kek: CryptoKey };

  beforeAll(async () => {
    resetRateLimitStore();
    server = createApp().listen(0);
    baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;

    const username = `bin_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
    const password = 'BinaryUpload!88';
    const v2 = await v2Registration(password);
    const reg = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(registrationBody(username, `${username}@test.example`, v2)),
    });
    const body = await reg.json();
    session = {
      userId: body.user.id,
      cookie: reg.headers.getSetCookie().map((c) => c.split(';')[0]).join('; '),
      csrf: body.csrfToken,
      kek: await vaultKek(v2),
    };
  }, 30_000);

  afterAll(() => server?.close());

  function uploadHeaders(meta: { name: string; wrappedKeyOwner: string; plaintextSize: number; formatVersion?: number }, overrides: Record<string, string> = {}) {
    return {
      Cookie: session.cookie,
      'X-SecureBox-CSRF': session.csrf,
      'Content-Type': 'application/octet-stream',
      'X-SecureBox-Name': encodeURIComponent(meta.name),
      'X-SecureBox-Wrapped-Key': Buffer.from(meta.wrappedKeyOwner, 'utf8').toString('base64url'),
      'X-SecureBox-Plaintext-Size': String(meta.plaintextSize),
      'X-SecureBox-Format-Version': String(meta.formatVersion ?? 3),
      'X-SecureBox-File-Count': '1',
      ...overrides,
    };
  }

  // Chunks that belong to no document and no upload in progress: what a failed upload must not leave.
  const orphanChunks = async () =>
    (
      (await getDatabase()
        .prepare(`SELECT COUNT(*) AS n FROM document_chunks WHERE document_id NOT IN (SELECT id FROM documents) AND document_id NOT IN (SELECT id FROM pending_uploads)`)
        .get()) as { n: number }
    ).n;
  const docCount = async () =>
    ((await getDatabase().prepare(`SELECT COUNT(*) AS n FROM documents WHERE owner_id = ?`).get(session.userId)) as { n: number }).n;

  it('uploads, lists, downloads and decrypts a 60 MiB chunked document', async () => {
    const data = new Uint8Array(60 * MiB);
    for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536));
    const { sboxBlob, key } = await encryptFileChunked(new Blob([data as BlobPart]), {
      originalName: 'scan.tiff',
      mimeType: 'image/tiff',
      size: data.length,
    });
    expect(sboxBlob.size).toBeGreaterThan(50 * 1000 * 1000);
    const keyHex = await exportKeyToHex(key);
    const wrappedKeyOwner = await wrapOwnerKeyWithKek(keyHex, session.kek, session.userId);

    const up = await fetch(`${baseUrl}/api/documents/upload`, {
      method: 'POST',
      headers: uploadHeaders({ name: 'scan.tiff', wrappedKeyOwner, plaintextSize: data.length }),
      body: sboxBlob,
    });
    expect(up.status).toBe(201);
    const { id, ciphertextSize } = await up.json();
    expect(ciphertextSize).toBe(sboxBlob.size);

    const list = await (await fetch(`${baseUrl}/api/documents`, { headers: { Cookie: session.cookie } })).json();
    const row = list.documents.find((d: { id: string }) => d.id === id);
    expect(row).toMatchObject({ name: 'scan.tiff', format_version: 3, plaintext_size: data.length, ciphertext_size: sboxBlob.size });
    const expectedSha = createHash('sha256').update(new Uint8Array(await sboxBlob.arrayBuffer())).digest('hex');
    expect(row.sha256_ciphertext).toBe(expectedSha); // computed server-side while streaming

    const dl = await fetch(`${baseUrl}/api/documents/${id}/download`, { headers: { Cookie: session.cookie } });
    const downloaded = await dl.blob();
    const ownerKey = await parseKeyFromInput(await unwrapOwnerKeyWithKek(row.wrapped_key_owner, session.kek, session.userId));
    const { plaintextBlob } = await decryptFileChunked(downloaded, ownerKey);
    const outHash = createHash('sha256').update(new Uint8Array(await plaintextBlob.arrayBuffer())).digest('hex');
    expect(outHash).toBe(createHash('sha256').update(data).digest('hex'));
    expect(await orphanChunks()).toBe(0);
  }, 120_000);

  it('stops at the storage quota mid-stream and leaves no partial file behind', async () => {
    const before = await docCount();
    // 60 MiB already stored; quota is 100 MiB. Send 50 MiB with no Content-Length so only the stream meter can stop it.
    const big = new Uint8Array(50 * MiB);
    big.set(new TextEncoder().encode('SBOX'), 0);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < big.length; i += 4 * MiB) controller.enqueue(big.subarray(i, i + 4 * MiB));
        controller.close();
      },
    });
    const res = await fetch(`${baseUrl}/api/documents/upload`, {
      method: 'POST',
      headers: uploadHeaders({ name: 'too-big', wrappedKeyOwner: await wrapOwnerKeyWithKek('ab'.repeat(32), session.kek, session.userId), plaintextSize: 1 }),
      body: stream,
      // @ts-expect-error Node fetch needs duplex for streaming request bodies
      duplex: 'half',
    }).catch((e) => e as Error);
    if (res instanceof Response) {
      expect(res.status).toBe(413);
    } // else: server closed the socket after replying, which also counts as a rejection
    expect(await docCount()).toBe(before);
    expect(await orphanChunks()).toBe(0);
  }, 60_000);

  it.each([
    ['wrong content type', { 'Content-Type': 'text/plain' }, 415],
    ['plaintext (non-envelope) owner key', { 'X-SecureBox-Wrapped-Key': Buffer.from('ab'.repeat(32)).toString('base64url') }, 400],
    ['unsupported format version', { 'X-SecureBox-Format-Version': '9' }, 400],
    ['missing CSRF token', { 'X-SecureBox-CSRF': '' }, 403],
  ])('rejects %s', async (_label, overrides, status) => {
    const before = await docCount();
    const wrappedKeyOwner = await wrapOwnerKeyWithKek('ab'.repeat(32), session.kek, session.userId);
    const res = await fetch(`${baseUrl}/api/documents/upload`, {
      method: 'POST',
      headers: uploadHeaders({ name: 'x', wrappedKeyOwner, plaintextSize: 1 }, overrides as Record<string, string>),
      body: new Blob([new TextEncoder().encode('SBOX\u0003payload') as BlobPart]),
    });
    expect(res.status).toBe(status);
    expect(await docCount()).toBe(before);
  });

  it('rejects a body that is not an .sbox artifact', async () => {
    const before = await docCount();
    const wrappedKeyOwner = await wrapOwnerKeyWithKek('ab'.repeat(32), session.kek, session.userId);
    const res = await fetch(`${baseUrl}/api/documents/upload`, {
      method: 'POST',
      headers: uploadHeaders({ name: 'plain.txt', wrappedKeyOwner, plaintextSize: 11 }),
      body: new Blob(['hello world']),
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toMatch(/not a SecureBox/);
    expect(await docCount()).toBe(before);
    expect(await orphanChunks()).toBe(0);
  });
});
