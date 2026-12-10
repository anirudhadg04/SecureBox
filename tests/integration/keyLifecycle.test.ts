// @vitest-environment jsdom
/**
 * Stage 4: key rotation and recovery, end to end, through the real AuthContext and api.ts
 * against a live server. A second user ("Bob") is driven with plain fetch to create shares.
 */
import { describe, expect, it, beforeAll, afterAll, afterEach } from 'vitest';
import { startBrowserHarness, BrowserHarness, realFetch } from '../helpers/browserHarness';
import { getDatabase } from '../../server/db';
import { resetRateLimitStore } from '../../server/middleware';
import { api, ApiError } from '../../src/services/api';
import { shareContextInfo, VaultUnlockError } from '../../src/ui/context/AuthContext';
import { encryptDocument, decryptAnyBlob } from '../../src/core/crypto/service';
import { encryptFileChunked } from '../../src/core/envelope/chunkedEnvelope';
import { exportKeyToHex, parseKeyFromInput, bytesToHex } from '../../src/core/crypto/keyUtils';
import {
  deriveMasterKek,
  exportKeyToJwk,
  generateSharingKeyPair,
  unwrapOwnerKeyWithKek,
  wrapKeyForRecipient,
  wrapOwnerKeyWithKek,
  wrapPrivateJwkWithKek,
} from '../../src/core/crypto/sharingKeyUtils';
import { combineRecoveryShares, openKekWithRecovery, parseRecoveryCode } from '../../src/core/recovery/recoveryKit';

const PASSWORD = 'Lifecycle!Pass1';
const NEW_PASSWORD = 'Lifecycle!Pass2';
const uniq = (p: string) => `${p}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

let h: BrowserHarness;

/** A second user operated with plain fetch: owns documents and shares them. */
async function makeBob() {
  const username = uniq('bob');
  const reg = await realFetch(`${h.baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, email: `${username}@test.example`, password: PASSWORD }),
  });
  const body = await reg.json();
  const cookie = reg.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
  const headers = { 'Content-Type': 'application/json', Cookie: cookie, 'X-SecureBox-CSRF': body.csrfToken };
  const userId: string = body.user.id;
  const kek = await deriveMasterKek(PASSWORD, userId);

  async function shareNewDocument(recipientUsername: string, text: string, recipientKeyVersion?: number) {
    const bytes = new TextEncoder().encode(text);
    const enc = await encryptDocument(bytes, { originalName: `${text.slice(0, 8)}.txt`, mimeType: 'text/plain', size: bytes.length });
    const up = await realFetch(`${h.baseUrl}/api/documents`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: text.slice(0, 8),
        ciphertextBase64: Buffer.from(enc.sboxBytes).toString('base64'),
        plaintextSize: bytes.length,
        formatVersion: 1,
        wrappedKeyOwner: await wrapOwnerKeyWithKek(await exportKeyToHex(enc.key), kek, userId),
      }),
    });
    const { id: documentId } = await up.json();
    const lookup = await (await realFetch(`${h.baseUrl}/api/sharing/public-key/${recipientUsername}`, { headers })).json();
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', enc.key));
    const wrapped = await wrapKeyForRecipient(raw, lookup.publicKeyJwk, shareContextInfo(documentId, lookup.userId));
    const res = await realFetch(`${h.baseUrl}/api/sharing/share`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        documentId,
        recipientUsername,
        wrappedKeyRecipient: wrapped.wrappedKeyBase64,
        ephemeralPublicKeyJwk: wrapped.ephemeralPublicKeyJwk,
        recipientKeyVersion: recipientKeyVersion ?? lookup.keyVersion,
      }),
    });
    return { status: res.status, documentId, lookedUpVersion: lookup.keyVersion as number };
  }

  return { username, userId, shareNewDocument };
}

async function openShared(documentId: string): Promise<string> {
  const { shares } = await api.listSharedWithMe();
  const share = shares.find((s) => s.document_id === documentId)!;
  const docKey = await h.ctx().unwrapShareKey(share);
  const blob = await api.downloadDocumentBlob(documentId);
  const result = await decryptAnyBlob(blob, await parseKeyFromInput(bytesToHex(docKey)));
  return new TextDecoder().decode(new Uint8Array(await result.downloadBlob.arrayBuffer()));
}

async function resetPassword(email: string, newPassword: string) {
  process.env.SECUREBOX_DEV_RESET_PREVIEW = 'true';
  try {
    const fp = await realFetch(`${h.baseUrl}/api/auth/forgot-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    const { devResetToken } = await fp.json();
    const rp = await realFetch(`${h.baseUrl}/api/auth/reset-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: devResetToken, newPassword }),
    });
    expect(rp.status).toBe(200);
  } finally {
    delete process.env.SECUREBOX_DEV_RESET_PREVIEW;
  }
}

describe('Stage 4: key rotation and recovery (real AuthContext + live server)', () => {
  beforeAll(() => {
    resetRateLimitStore();
    h = startBrowserHarness();
  });
  afterAll(() => h.close());
  afterEach(async () => {
    await h.unmount();
    h.cookieJar.clear();
  });

  it('rotation keeps access to existing shares and new shares bind to the new key version', async () => {
    const bob = await makeBob();
    const alice = uniq('alice');
    await h.mount();
    await h.run((c) => c.register(alice, `${alice}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked && h.ctx().sharingKeyVersion === 1);

    const first = await bob.shareNewDocument(alice, 'first secret document');
    expect(first.status).toBe(201);
    expect(await openShared(first.documentId)).toBe('first secret document');

    const rotation = await h.run((c) => c.rotateSharingKeypair());
    expect(rotation).toEqual({ keyVersion: 2, rewrappedShares: 1, skippedShares: 0 });
    expect(h.ctx().sharingKeyVersion).toBe(2);

    // Existing share was re-wrapped to v2 and still opens.
    const { shares } = await api.listSharedWithMe();
    expect(shares.find((s) => s.document_id === first.documentId)!.recipient_key_version).toBe(2);
    expect(await openShared(first.documentId)).toBe('first secret document');
    expect((await api.getKeypairHistory()).keys.map((k) => k.keyVersion)).toEqual([1]);

    // A share wrapped to the stale v1 public key is refused; a fresh lookup issues it under v2.
    const stale = await bob.shareNewDocument(alice, 'second document', 1);
    expect(stale.status).toBe(409);
    const second = await bob.shareNewDocument(alice, 'second document');
    expect(second).toMatchObject({ status: 201, lookedUpVersion: 2 });
    expect(await openShared(second.documentId)).toBe('second document');

    // The public key cannot be silently swapped outside of rotation.
    const rogue = await generateSharingKeyPair();
    await expect(
      api.saveSharingKeypair({
        publicKeyJwk: await exportKeyToJwk(rogue.publicKey),
        encryptedPrivateKey: await wrapPrivateJwkWithKek(await exportKeyToJwk(rogue.privateKey), h.ctx().masterKek!, h.ctx().user!.id),
      })
    ).rejects.toMatchObject({ status: 409 });

    // A client that rotates without re-wrapping leaves shares on v2: they must open via history.
    const kp = await generateSharingKeyPair();
    await api.rotateSharingKeypair({
      publicKeyJwk: await exportKeyToJwk(kp.publicKey),
      encryptedPrivateKey: await wrapPrivateJwkWithKek(await exportKeyToJwk(kp.privateKey), h.ctx().masterKek!, h.ctx().user!.id),
      expectedKeyVersion: 2,
      rewrappedShares: [],
    });
    await h.unmount();
    h.cookieJar.clear();
    await h.mount();
    await h.run((c) => c.login(alice, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    expect(h.ctx().sharingKeyVersion).toBe(3);
    expect(await openShared(first.documentId)).toBe('first secret document');
    expect(await openShared(second.documentId)).toBe('second document');

    // Rotating again migrates both v2 shares forward via the retired key.
    const again = await h.run((c) => c.rotateSharingKeypair());
    expect(again).toEqual({ keyVersion: 4, rewrappedShares: 2, skippedShares: 0 });
    const versions = (await api.listSharedWithMe()).shares.map((s) => s.recipient_key_version);
    expect(versions).toEqual([4, 4]);
  }, 120_000);

  it('a recovery code restores the vault after a password reset and re-wraps every key', async () => {
    const bob = await makeBob();
    const carol = uniq('carol');
    await h.mount();
    await h.run((c) => c.register(carol, `${carol}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    const uid = h.ctx().user!.id;

    // Carol stores a chunked document through the real binary upload path; Bob shares one to her.
    const content = new TextEncoder().encode('carol private payload '.repeat(500));
    const enc = await encryptFileChunked(new Blob([content as BlobPart]), { originalName: 'notes.txt', mimeType: 'text/plain', size: content.length }, { chunkSize: 4096 });
    const docKeyHex = await exportKeyToHex(enc.key);
    const { id: docId } = await api.uploadDocumentBinary(enc.sboxBlob, {
      name: 'notes',
      plaintextSize: content.length,
      formatVersion: 3,
      fileCount: 1,
      wrappedKeyOwner: await wrapOwnerKeyWithKek(docKeyHex, h.ctx().masterKek!, uid),
    });
    const shared = await bob.shareNewDocument(carol, 'shared before reset');
    expect(shared.status).toBe(201);

    await expect(h.run((c) => c.createRecoveryKit('not-my-password', { mode: 'code' }))).rejects.toThrow(/Incorrect password/);
    const kit = await h.run((c) => c.createRecoveryKit(PASSWORD, { mode: 'code' }));
    expect(kit.mode).toBe('code');
    const oldCode = (kit as { code: string }).code;
    const stored = await api.getRecoveryKit();
    expect(stored).toMatchObject({ kind: 'code' });
    expect(stored!.wrappedKek).not.toContain(oldCode);

    // Password reset, then sign in: keys are sealed under the old password, so the vault stays locked.
    await resetPassword(`${carol}@test.example`, NEW_PASSWORD);
    await h.unmount();
    h.cookieJar.clear();
    await h.mount();
    await h.run((c) => c.login(carol, NEW_PASSWORD));
    await h.waitFor(() => h.ctx().authState === 'authenticated' && h.ctx().vaultLockReason === 'password_mismatch');
    expect(h.ctx().isVaultUnlocked).toBe(false);

    const wrappedBefore = (getDatabase().prepare(`SELECT wrapped_key_owner FROM documents WHERE id = ?`).get(docId) as { wrapped_key_owner: string }).wrapped_key_owner;
    const secret = await parseRecoveryCode(oldCode);
    await expect(h.run((c) => c.recoverVault('wrong-password', secret.slice()))).rejects.toThrow(/Incorrect account password/);
    const otherSecret = crypto.getRandomValues(new Uint8Array(20));
    await expect(h.run((c) => c.recoverVault(NEW_PASSWORD, otherSecret))).rejects.toThrow(/do not match/);
    // Failed attempts changed nothing.
    expect((getDatabase().prepare(`SELECT wrapped_key_owner FROM documents WHERE id = ?`).get(docId) as { wrapped_key_owner: string }).wrapped_key_owner).toBe(wrappedBefore);

    const result = await h.run((c) => c.recoverVault(NEW_PASSWORD, secret.slice()));
    expect(result.documents).toBe(1);
    expect(result.newKit?.mode).toBe('code');
    await h.waitFor(() => h.ctx().isVaultUnlocked);

    // Everything opens under the new password's KEK.
    const { documents } = await api.listDocuments();
    const hex = await unwrapOwnerKeyWithKek(documents.find((d) => d.id === docId)!.wrapped_key_owner, h.ctx().masterKek!, uid);
    expect(hex).toBe(docKeyHex);
    const out = await decryptAnyBlob(await api.downloadDocumentBlob(docId), await parseKeyFromInput(hex));
    // Compare as text: jsdom and Node Uint8Arrays come from different realms.
    expect(new TextDecoder().decode(await out.downloadBlob.arrayBuffer())).toBe(new TextDecoder().decode(content));
    expect(await openShared(shared.documentId)).toBe('shared before reset');

    // The old code is dead; the replacement opens the new kit.
    const newKitRecord = await api.getRecoveryKit();
    await expect(openKekWithRecovery(newKitRecord!.wrappedKek, secret, uid)).rejects.toThrow();
    const newSecret = await parseRecoveryCode((result.newKit as { code: string }).code);
    expect((await openKekWithRecovery(newKitRecord!.wrappedKek, newSecret, uid)).length).toBe(32);

    // A normal sign-in with the new password now unlocks directly.
    await h.run((c) => c.logout());
    await h.run((c) => c.login(carol, NEW_PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    expect(h.ctx().vaultLockReason).toBeNull();
  }, 180_000);

  it('sign-up issues a recovery code that opens the stored kit', async () => {
    const erin = uniq('erin');
    await h.mount();
    await h.run((c) => c.register(erin, `${erin}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked && h.ctx().pendingRecoveryKit !== null);
    const kit = h.ctx().pendingRecoveryKit!;
    expect(kit.mode).toBe('code');
    const stored = await api.getRecoveryKit();
    const secret = await parseRecoveryCode((kit as { code: string }).code);
    expect((await openKekWithRecovery(stored!.wrappedKek, secret, h.ctx().user!.id)).length).toBe(32);

    await h.run(async (c) => c.dismissPendingRecoveryKit());
    expect(h.ctx().pendingRecoveryKit).toBeNull();
  }, 60_000);

  it('a mistyped password is reported as such, and Lock forgets the keys without signing out', async () => {
    const finn = uniq('finn');
    await h.mount();
    await h.run((c) => c.register(finn, `${finn}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);

    await h.run(async (c) => c.lockVault());
    await h.waitFor(() => !h.ctx().isVaultUnlocked);
    expect(h.ctx().user).not.toBeNull();
    expect(h.ctx().sharingPrivateKey).toBeNull();
    expect(h.ctx().vaultLockReason).toBe('not_unlocked');

    const err = await h.run((c) => c.unlockVault('Wrong!Pass9')).catch((e) => e);
    expect(err).toBeInstanceOf(VaultUnlockError);
    expect(err.code).toBe('wrong_password');
    // A typo must never send the user down the recovery path.
    expect(h.ctx().vaultLockReason).toBe('not_unlocked');

    await h.run((c) => c.unlockVault(PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
  }, 60_000);

  it('after a reset, the new password is recognised as correct but needing recovery', async () => {
    const gail = uniq('gail');
    await h.mount();
    await h.run((c) => c.register(gail, `${gail}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    await resetPassword(`${gail}@test.example`, NEW_PASSWORD);
    await h.unmount();
    h.cookieJar.clear();
    await h.mount();
    await h.run((c) => c.login(gail, NEW_PASSWORD));
    await h.waitFor(() => h.ctx().vaultLockReason === 'password_mismatch');

    const err = await h.run((c) => c.unlockVault(NEW_PASSWORD)).catch((e) => e);
    expect(err).toBeInstanceOf(VaultUnlockError);
    expect(err.code).toBe('password_mismatch');
    // The old password still opens the vault itself, which is the way out when no kit exists.
    await h.run((c) => c.unlockVault(PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
  }, 60_000);

  it('M-of-N shares recover the vault, and the server refuses a partial re-key', async () => {
    const dave = uniq('dave');
    await h.mount();
    await h.run((c) => c.register(dave, `${dave}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    const uid = h.ctx().user!.id;

    const bytes = new TextEncoder().encode('dave ledger');
    const enc = await encryptDocument(bytes, { originalName: 'ledger.txt', mimeType: 'text/plain', size: bytes.length });
    const keyHex = await exportKeyToHex(enc.key);
    await api.uploadDocumentBinary(new Blob([enc.sboxBytes as BlobPart]), {
      name: 'ledger',
      plaintextSize: bytes.length,
      formatVersion: 1,
      fileCount: 1,
      wrappedKeyOwner: await wrapOwnerKeyWithKek(keyHex, h.ctx().masterKek!, uid),
    });

    const kit = await h.run((c) => c.createRecoveryKit(PASSWORD, { mode: 'shamir', threshold: 2, shareCount: 3 }));
    expect(kit).toMatchObject({ mode: 'shamir', threshold: 2 });
    const shares = (kit as { shares: string[] }).shares;
    expect(shares).toHaveLength(3);

    // Server-side integrity: a re-key that omits a document is rejected atomically.
    const kp = await api.getMyKeypair();
    await expect(
      api.rekeyVault({ encryptedPrivateKey: kp!.encryptedPrivateKey, history: [], documents: [], recoveryKit: null })
    ).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 409);
    expect(await api.getRecoveryKit()).toMatchObject({ kind: 'shamir', threshold: 2, shareCount: 3 });

    await resetPassword(`${dave}@test.example`, NEW_PASSWORD);
    await h.unmount();
    h.cookieJar.clear();
    await h.mount();
    await h.run((c) => c.login(dave, NEW_PASSWORD));
    await h.waitFor(() => h.ctx().vaultLockReason === 'password_mismatch');

    await expect(combineRecoveryShares([shares[1]])).rejects.toThrow(/needs 2/);
    const secret = await combineRecoveryShares([shares[2], shares[0]]);
    const result = await h.run((c) => c.recoverVault(NEW_PASSWORD, secret));
    expect(result.newKit).toMatchObject({ mode: 'shamir', threshold: 2 });
    await h.waitFor(() => h.ctx().isVaultUnlocked);

    const { documents } = await api.listDocuments();
    expect(await unwrapOwnerKeyWithKek(documents[0].wrapped_key_owner, h.ctx().masterKek!, uid)).toBe(keyHex);
  }, 180_000);
});
