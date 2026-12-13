import { describe, expect, it, beforeEach, afterEach } from 'vitest';
import type { Server } from 'http';
import { createApp } from '../../server';
import { getDatabase } from '../../server/db';
import { hashPassword, generateSecureToken, hashToken } from '../../server/crypto';
import { encryptDocument, decryptDocument } from '../../src/core/crypto/service';
import {
  generateSharingKeyPair,
  exportKeyToJwk,
  wrapKeyForRecipient,
  unwrapKeyAsRecipient,
  deriveMasterKek,
  wrapPrivateJwkWithKek,
  wrapOwnerKeyWithKek,
  unwrapOwnerKeyWithKek,
} from '../../src/core/crypto/sharingKeyUtils';

describe('Libraries: filing shared files into per-user folders', () => {
  let server: Server;
  let baseUrl: string;

  beforeEach(() => {
    server = createApp().listen(0);
    baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
  });

  afterEach(() => {
    server?.close();
  });

  async function account(prefix: string) {
    const db = getDatabase();
    const { hash, salt } = await hashPassword('Password123!');
    const now = Date.now();
    const suffix = `${now}_${Math.random().toString(36).slice(2, 7)}`;
    const userId = `usr_${suffix}`;
    const username = `${prefix}_${suffix}`;
    await db
      .prepare(`INSERT INTO users (id, username, email, password_hash, password_salt, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(userId, username, `${username}@example.com`, hash, salt, now, now);
    const sessionToken = generateSecureToken();
    const csrfToken = generateSecureToken();
    await db
      .prepare(`INSERT INTO sessions (id, user_id, session_token_hash, csrf_token, expires_at, created_at, last_active_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(`ses_${suffix}`, userId, hashToken(sessionToken), csrfToken, now + 86_400_000, now, now);
    const keypair = await generateSharingKeyPair();
    const publicJwk = await exportKeyToJwk(keypair.publicKey);
    const kek = await deriveMasterKek('TestPassword123!', userId);
    await db
      .prepare(`INSERT INTO user_keypairs (user_id, public_key_jwk, encrypted_private_key, key_version, created_at) VALUES (?, ?, ?, 1, ?)`)
      .run(userId, JSON.stringify(publicJwk), await wrapPrivateJwkWithKek(await exportKeyToJwk(keypair.privateKey), kek, userId), now);
    const cookie = `sbox_session=${sessionToken}`;
    const call = (path: string, init: { method?: string; body?: unknown } = {}) =>
      fetch(`${baseUrl}${path}`, {
        method: init.method ?? 'GET',
        headers: { Cookie: cookie, 'Content-Type': 'application/json', 'X-SecureBox-CSRF': csrfToken },
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
      });
    return { userId, username, kek, keypair, publicJwk, call };
  }

  /** Bob uploads a send-only file and shares it with Alice. */
  async function sendFile(bob: Awaited<ReturnType<typeof account>>, alice: Awaited<ReturnType<typeof account>>, text: string) {
    const bytes = new TextEncoder().encode(text);
    const enc = await encryptDocument(bytes, { originalName: 'contract.txt', mimeType: 'text/plain', size: bytes.length });
    const rawKey = new Uint8Array(await crypto.subtle.exportKey('raw', enc.key));
    const upload = await bob.call('/api/documents', {
      method: 'POST',
      body: {
        name: 'contract',
        ciphertextBase64: Buffer.from(enc.sboxBytes).toString('base64'),
        plaintextSize: bytes.length,
        mimeType: 'text/plain',
        formatVersion: 1,
        fileCount: 1,
        wrappedKeyOwner: await wrapOwnerKeyWithKek(Buffer.from(rawKey).toString('hex'), bob.kek, bob.userId),
        purpose: 'share',
      },
    });
    expect(upload.status).toBe(201);
    const documentId = (await upload.json()).id as string;
    const wrapped = await wrapKeyForRecipient(rawKey, alice.publicJwk, `doc:${documentId}:recipient:${alice.userId}:v1`);
    const share = await bob.call('/api/sharing/share', {
      method: 'POST',
      body: {
        documentId,
        recipientUsername: alice.username,
        wrappedKeyRecipient: wrapped.wrappedKeyBase64,
        ephemeralPublicKeyJwk: wrapped.ephemeralPublicKeyJwk,
        recipientKeyVersion: 1,
      },
    });
    expect(share.status).toBe(201);
    return { documentId, shareId: (await share.json()).shareId as string };
  }

  it('lets sender and recipient each file the same shared file into their own library', async () => {
    const bob = await account('bob');
    const alice = await account('alice');
    const eve = await account('eve');
    const secret = `lease agreement ${Date.now()}`;
    const { documentId, shareId } = await sendFile(bob, alice, secret);

    // Bob files the file he sent: it becomes a vault file so it no longer expires with the share.
    const bobLib = await (await bob.call('/api/libraries', { method: 'POST', body: { name: '  Lease with Alice ' } })).json();
    expect(bobLib.name).toBe('Lease with Alice');
    const bobAdd = await bob.call(`/api/libraries/${bobLib.id}/items`, { method: 'POST', body: { shareId } });
    expect(bobAdd.status).toBe(201);
    expect((await bobAdd.json()).direction).toBe('sent');
    const shareOnly = (await getDatabase().prepare(`SELECT share_only FROM documents WHERE id = ?`).get(documentId)) as { share_only: number };
    expect(shareOnly.share_only).toBe(0);

    // Eve can neither see Bob's library nor file Alice's share.
    expect((await eve.call(`/api/libraries/${bobLib.id}`)).status).toBe(404);
    const eveLib = await (await eve.call('/api/libraries', { method: 'POST', body: { name: 'Eve' } })).json();
    expect((await eve.call(`/api/libraries/${eveLib.id}/items`, { method: 'POST', body: { shareId, wrappedKeyOwner: 'x' } })).status).toBe(404);
    expect((await eve.call(`/api/libraries/${bobLib.id}/items`, { method: 'POST', body: { documentId } })).status).toBe(404);

    // Alice saves her own copy: the key is re-wrapped under her KEK in the "browser".
    const aliceLib = await (await alice.call('/api/libraries', { method: 'POST', body: { name: 'Lease with Bob' } })).json();
    expect((await alice.call(`/api/libraries/${aliceLib.id}/items`, { method: 'POST', body: { shareId, wrappedKeyOwner: 'not-an-envelope' } })).status).toBe(400);

    const incoming = (await (await alice.call('/api/sharing/shared-with-me')).json()).shares.find((s: any) => s.share_id === shareId);
    const docKey = await unwrapKeyAsRecipient(
      incoming.wrapped_key_recipient,
      incoming.ephemeralPublicKeyJwk,
      alice.keypair.privateKey,
      `doc:${documentId}:recipient:${alice.userId}:v1`
    );
    const wrappedKeyOwner = await wrapOwnerKeyWithKek(Buffer.from(docKey).toString('hex'), alice.kek, alice.userId);
    const aliceAdd = await alice.call(`/api/libraries/${aliceLib.id}/items`, { method: 'POST', body: { shareId, wrappedKeyOwner, removeShare: true } });
    expect(aliceAdd.status).toBe(201);
    const added = await aliceAdd.json();
    expect(added).toMatchObject({ direction: 'received', copied: true });
    expect(added.documentId).not.toBe(documentId);

    // The share was closed in the same step, so it is no longer in Shared with me.
    const after = (await (await alice.call('/api/sharing/shared-with-me')).json()).shares;
    expect(after.some((s: any) => s.share_id === shareId)).toBe(false);

    // Alice's library lists the copy, attributed to Bob, and it decrypts with her own vault key.
    const detail = await (await alice.call(`/api/libraries/${aliceLib.id}`)).json();
    expect(detail.items).toHaveLength(1);
    expect(detail.items[0]).toMatchObject({ id: added.documentId, direction: 'received', counterpart_username: bob.username, name: 'contract' });
    const keyHex = await unwrapOwnerKeyWithKek(detail.items[0].wrapped_key_owner, alice.kek, alice.userId);
    const key = await crypto.subtle.importKey('raw', Buffer.from(keyHex, 'hex'), { name: 'AES-GCM' }, false, ['decrypt']);
    const sbox = new Uint8Array(await (await alice.call(`/api/documents/${added.documentId}/download`)).arrayBuffer());
    const plain = await decryptDocument(sbox, key);
    expect(new TextDecoder().decode(plain.plaintext)).toBe(secret);

    // Listing shows the collaborator on each side.
    const aliceList = (await (await alice.call('/api/libraries')).json()).libraries;
    expect(aliceList.find((l: any) => l.id === aliceLib.id)).toMatchObject({ item_count: 1, collaborators: [bob.username] });
    const bobList = (await (await bob.call('/api/libraries')).json()).libraries;
    expect(bobList.find((l: any) => l.id === bobLib.id)).toMatchObject({ item_count: 1, collaborators: [alice.username] });

    // Filing the same received file into a second library reuses Alice's copy.
    const second = await (await alice.call('/api/libraries', { method: 'POST', body: { name: 'Everything from Bob' } })).json();
    const again = await (await alice.call(`/api/libraries/${second.id}/items`, { method: 'POST', body: { shareId } })).json();
    expect(again).toMatchObject({ documentId: added.documentId, copied: false });

    // Bob deleting his document does not touch Alice's copy.
    expect((await bob.call(`/api/documents/${documentId}`, { method: 'DELETE' })).status).toBe(200);
    expect((await alice.call(`/api/documents/${added.documentId}/download`)).status).toBe(200);
    expect((await (await bob.call(`/api/libraries/${bobLib.id}`)).json()).items).toHaveLength(0);

    // Removing an item or the library leaves the document in the vault.
    expect((await alice.call(`/api/libraries/${aliceLib.id}/items/${added.documentId}`, { method: 'DELETE' })).status).toBe(200);
    expect((await alice.call(`/api/libraries/${second.id}`, { method: 'DELETE' })).status).toBe(200);
    const vault = (await (await alice.call('/api/documents')).json()).documents;
    expect(vault.some((d: any) => d.id === added.documentId)).toBe(true);
  });

  it('refuses to copy a received file once the share has been revoked', async () => {
    const bob = await account('bob');
    const alice = await account('alice');
    const { shareId } = await sendFile(bob, alice, 'short-lived');
    expect((await bob.call('/api/sharing/revoke', { method: 'POST', body: { shareId } })).status).toBe(200);
    const lib = await (await alice.call('/api/libraries', { method: 'POST', body: { name: 'Late' } })).json();
    const res = await alice.call(`/api/libraries/${lib.id}/items`, { method: 'POST', body: { shareId, wrappedKeyOwner: 'x' } });
    // The send-only document is purged on revoke, so the share is simply gone.
    expect([404, 410]).toContain(res.status);
  });

  it('validates library names', async () => {
    const alice = await account('alice');
    expect((await alice.call('/api/libraries', { method: 'POST', body: { name: '   ' } })).status).toBe(400);
    expect((await alice.call('/api/libraries', { method: 'POST', body: { name: 'x'.repeat(81) } })).status).toBe(400);
  });
});
