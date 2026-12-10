import { describe, expect, it, beforeAll, afterAll } from 'vitest';
import { registrationBody, v2Registration, vaultKek } from '../helpers/v2Auth';
import type { Server } from 'http';
import { createApp } from '../../server';
import { resetRateLimitStore } from '../../server/middleware';
import { encryptDocument, decryptDocument } from '../../src/core/crypto/service';
import { computeSha256 } from '../../src/core/hashing/sha256';
import { bytesToBase64 } from '../../src/core/encoding/base64';
import { wrapOwnerKeyWithKek } from '../../src/core/crypto/sharingKeyUtils';
import { exportKeyToHex } from '../../src/core/crypto/keyUtils';

describe('Stage 3: 0-byte documents encrypt, upload and decrypt with accurate metadata', () => {
  let server: Server;
  let baseUrl: string;

  beforeAll(() => {
    resetRateLimitStore();
    server = createApp().listen(0);
    baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
  });

  afterAll(() => server?.close());

  it('round-trips an empty file and stores plaintext_size = 0 (not the ciphertext length)', async () => {
    const username = `zero_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
    const password = 'ZeroBytePass!12';
    const v2 = await v2Registration(password);
    const reg = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(registrationBody(username, `${username}@test.example`, v2)),
    });
    expect(reg.status).toBe(201);
    const { user, csrfToken } = await reg.json();
    const cookie = reg.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
    const headers = { 'Content-Type': 'application/json', Cookie: cookie, 'X-SecureBox-CSRF': csrfToken };

    const empty = new Uint8Array(0);
    const { sboxBytes, key } = await encryptDocument(empty, { originalName: 'empty.txt', mimeType: 'text/plain', size: 0 });
    expect(sboxBytes.length).toBeGreaterThan(0);

    // Same expression EncryptPanel now uses: `??` keeps a legitimate 0 instead of falling back.
    const encryptedSummary = { fileCount: 1, totalSize: 0 };
    const plaintextSize = encryptedSummary?.totalSize ?? sboxBytes.length;
    expect(plaintextSize).toBe(0);

    const kek = await vaultKek(v2);
    const up = await fetch(`${baseUrl}/api/documents`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'empty',
        ciphertextBase64: bytesToBase64(sboxBytes),
        plaintextSize,
        mimeType: 'application/octet-stream',
        formatVersion: 1,
        fileCount: 1,
        sha256Ciphertext: await computeSha256(sboxBytes),
        wrappedKeyOwner: await wrapOwnerKeyWithKek(await exportKeyToHex(key), kek, user.id),
      }),
    });
    expect(up.status).toBe(201);
    const { id } = await up.json();

    const list = await (await fetch(`${baseUrl}/api/documents`, { headers })).json();
    const doc = list.documents.find((d: { id: string }) => d.id === id);
    expect(doc.plaintext_size).toBe(0);
    expect(doc.ciphertext_size).toBe(sboxBytes.length);

    const dl = await fetch(`${baseUrl}/api/documents/${id}/download`, { headers });
    const downloaded = new Uint8Array(await dl.arrayBuffer());
    expect(downloaded).toEqual(sboxBytes);
    const { plaintext, metadata } = await decryptDocument(downloaded, key);
    expect(plaintext.byteLength).toBe(0);
    expect(metadata.size).toBe(0);
  });
});
