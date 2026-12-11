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
  exportKeyToJwk,
  generateSharingKeyPair,
  unwrapOwnerKeyWithKek,
  wrapKeyForRecipient,
  wrapOwnerKeyWithKek,
  wrapPrivateJwkWithKek,
} from '../../src/core/crypto/sharingKeyUtils';
import { combineRecoveryShares, openKekWithRecovery, parseRecoveryCode } from '../../src/core/recovery/recoveryKit';
import { derivePasswordKeys, isArgon2 } from '../../src/core/crypto/passwordKdf';
import { registrationBody, resetBody, v2Registration, vaultKek } from '../helpers/v2Auth';

/** authKey for the signed-in account, as the browser derives it (for direct API calls). */
async function authKeyFor(password: string): Promise<string> {
  const { authKdf } = await api.getKeyParams();
  if (!isArgon2(authKdf)) throw new Error('expected an upgraded account');
  return (await derivePasswordKeys(password, authKdf)).authKey;
}

const PASSWORD = 'Lifecycle!Pass1';
const NEW_PASSWORD = 'Lifecycle!Pass2';
const uniq = (p: string) => `${p}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

let h: BrowserHarness;

/** A second user operated with plain fetch: owns documents and shares them. */
async function makeBob() {
  const username = uniq('bob');
  const v2 = await v2Registration(PASSWORD);
  const reg = await realFetch(`${h.baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(registrationBody(username, `${username}@test.example`, v2)),
  });
  const body = await reg.json();
  const cookie = reg.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
  const headers = { 'Content-Type': 'application/json', Cookie: cookie, 'X-SecureBox-CSRF': body.csrfToken };
  const userId: string = body.user.id;
  const kek = await vaultKek(v2);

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
      body: JSON.stringify(await resetBody(devResetToken, newPassword)),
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
    // Every test signs in several times from one IP; keep tests independent of the per-minute limit.
    resetRateLimitStore();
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

  it('a recovery code restores the vault after a password reset, and the same code keeps working', async () => {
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

    const wrappedBefore = (await getDatabase().prepare(`SELECT wrapped_key_owner FROM documents WHERE id = ?`).get(docId) as { wrapped_key_owner: string }).wrapped_key_owner;
    const secret = await parseRecoveryCode(oldCode);
    await expect(h.run((c) => c.recoverVault('wrong-password', secret.slice()))).rejects.toThrow(/Incorrect account password/);
    const otherSecret = crypto.getRandomValues(new Uint8Array(20));
    await expect(h.run((c) => c.recoverVault(NEW_PASSWORD, otherSecret))).rejects.toThrow(/do not match/);
    // Failed attempts changed nothing.
    expect((await getDatabase().prepare(`SELECT wrapped_key_owner FROM documents WHERE id = ?`).get(docId) as { wrapped_key_owner: string }).wrapped_key_owner).toBe(wrappedBefore);

    const result = await h.run((c) => c.recoverVault(NEW_PASSWORD, secret.slice()));
    expect(result.documents).toBe(1);
    // The code restored the vault key itself; it is re-sealed under the new password, nothing else changes.
    expect(result.newKit).toBeNull();
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    expect((await getDatabase().prepare(`SELECT wrapped_key_owner FROM documents WHERE id = ?`).get(docId) as { wrapped_key_owner: string }).wrapped_key_owner).toBe(wrappedBefore);

    // Everything opens with the vault key.
    const { documents } = await api.listDocuments();
    const hex = await unwrapOwnerKeyWithKek(documents.find((d) => d.id === docId)!.wrapped_key_owner, h.ctx().masterKek!, uid);
    expect(hex).toBe(docKeyHex);
    const out = await decryptAnyBlob(await api.downloadDocumentBlob(docId), await parseKeyFromInput(hex));
    // Compare as text: jsdom and Node Uint8Arrays come from different realms.
    expect(new TextDecoder().decode(await out.downloadBlob.arrayBuffer())).toBe(new TextDecoder().decode(content));
    expect(await openShared(shared.documentId)).toBe('shared before reset');

    // The written-down code is still valid (and now counts as confirmed): no new code to store.
    const kitAfter = await api.getRecoveryKit();
    expect(kitAfter).toMatchObject({ wrappedKek: stored!.wrappedKek, confirmed: true });
    expect((await openKekWithRecovery(kitAfter!.wrappedKek, secret, uid)).length).toBe(32);
    expect(h.ctx().pendingRecoveryKit).toBeNull();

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

    // Not relied on until the user confirms storing the code.
    expect(stored!.confirmed).toBe(false);
    await h.run((c) => c.confirmPendingRecoveryKit());
    expect(h.ctx().pendingRecoveryKit).toBeNull();
    expect((await api.getRecoveryKit())!.confirmed).toBe(true);

    // A confirmed kit is never replaced automatically, even by a racing tab.
    expect(await api.saveRecoveryKit({ wrappedKek: stored!.wrappedKek, kind: 'code' }, { ifAbsent: true })).toBe(false);
  }, 60_000);

  it('concurrent tabs issuing a kit: only one code wins, and a stale tab cannot confirm the newer kit', async () => {
    const jade = uniq('jade');
    await h.mount();
    await h.run((c) => c.register(jade, `${jade}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().pendingRecoveryKit !== null);
    const first = await api.getRecoveryKit();

    // A second tab racing to issue one while the first is still unconfirmed is refused.
    expect(await api.saveRecoveryKit({ wrappedKek: first!.wrappedKek, kind: 'shamir', threshold: 2, shareCount: 3 }, { ifAbsent: true })).toBe(false);
    expect(await api.getRecoveryKit()).toMatchObject({ kind: 'code', createdAt: first!.createdAt });

    // An abandoned unconfirmed kit (older than the pending window) may be replaced.
    await getDatabase().prepare(`UPDATE recovery_kits SET created_at = ? WHERE wrapped_kek = ?`).run(Date.now() - 11 * 60 * 1000, first!.wrappedKek);
    const replacement = (await api.getRecoveryKit())!;
    expect(await api.saveRecoveryKit({ wrappedKek: replacement.wrappedKek, kind: 'code' }, { ifAbsent: true })).toBe(true);

    // Confirming is bound to the exact kit: a different sealed KEK is refused.
    await expect(api.confirmRecoveryKit('not-the-current-kit')).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 409);
    expect((await api.getRecoveryKit())!.confirmed).toBe(false);
  }, 60_000);

  it('Lock and logout reach other tabs; an idle-style local lock does not', async () => {
    const kira = uniq('kira');
    await h.mount();
    await h.run((c) => c.register(kira, `${kira}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    const uid = h.ctx().user!.id;
    const otherTab = new BroadcastChannel('securebox-vault');
    const received: Array<{ type: string; userId?: string }> = [];
    otherTab.onmessage = (e) => received.push(e.data);
    try {
      // This tab's explicit Lock is announced to other tabs.
      await h.run(async (c) => c.lockVault());
      await h.waitFor(() => received.some((m) => m.type === 'lock' && m.userId === uid));

      // Another tab's Lock locks this one; a lock for a different account is ignored.
      await h.run((c) => c.unlockVault(PASSWORD));
      await h.waitFor(() => h.ctx().isVaultUnlocked);
      otherTab.postMessage({ type: 'lock', userId: 'someone-else' });
      await new Promise((r) => setTimeout(r, 100));
      expect(h.ctx().isVaultUnlocked).toBe(true);
      otherTab.postMessage({ type: 'lock', userId: uid });
      await h.waitFor(() => !h.ctx().isVaultUnlocked);
      expect(h.ctx().user).not.toBeNull();

      // Another tab's logout signs this one out too.
      otherTab.postMessage({ type: 'logout' });
      await h.waitFor(() => h.ctx().user === null);
      expect(h.ctx().logoutNotice).toMatch(/another tab/);
    } finally {
      otherTab.close();
    }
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

  it('without a recovery code, the previous password moves the vault to the new one and issues a code', async () => {
    const hana = uniq('hana');
    await h.mount();
    await h.run((c) => c.register(hana, `${hana}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    const uid = h.ctx().user!.id;
    // Simulate an account created before sign-up kits existed.
    await api.deleteRecoveryKit();
    const bytes = new TextEncoder().encode('hana notes');
    const enc = await encryptDocument(bytes, { originalName: 'n.txt', mimeType: 'text/plain', size: bytes.length });
    const keyHex = await exportKeyToHex(enc.key);
    await api.uploadDocumentBinary(new Blob([enc.sboxBytes as BlobPart]), {
      name: 'notes', plaintextSize: bytes.length, formatVersion: 1, fileCount: 1,
      wrappedKeyOwner: await wrapOwnerKeyWithKek(keyHex, h.ctx().masterKek!, uid),
    });

    await resetPassword(`${hana}@test.example`, NEW_PASSWORD);
    await h.unmount();
    h.cookieJar.clear();
    await h.mount();
    await h.run((c) => c.login(hana, NEW_PASSWORD));
    await h.waitFor(() => h.ctx().vaultLockReason === 'password_mismatch');
    expect(await api.getRecoveryKit()).toBeNull();

    await expect(h.run((c) => c.migrateFromPreviousPassword('Not!ThePass1', NEW_PASSWORD))).rejects.toThrow(/isn't the password/);
    await expect(h.run((c) => c.migrateFromPreviousPassword(PASSWORD, 'Wrong!Current1'))).rejects.toThrow(/Incorrect current password/);

    const r = await h.run((c) => c.migrateFromPreviousPassword(PASSWORD, NEW_PASSWORD));
    expect(r.documents).toBe(1);
    await h.waitFor(() => h.ctx().isVaultUnlocked && h.ctx().pendingRecoveryKit !== null);
    const { documents } = await api.listDocuments();
    expect(await unwrapOwnerKeyWithKek(documents[0].wrapped_key_owner, h.ctx().masterKek!, uid)).toBe(keyHex);
    const kit = await api.getRecoveryKit();
    const code = (h.ctx().pendingRecoveryKit as { code: string }).code;
    expect((await openKekWithRecovery(kit!.wrappedKek, await parseRecoveryCode(code), uid)).length).toBe(32);

    // From now on the new password opens it directly.
    await h.run((c) => c.logout());
    await h.run((c) => c.login(hana, NEW_PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
  }, 120_000);

  it('with nothing left to open the vault, starting fresh clears it and creates a working one', async () => {
    const bob = await makeBob();
    const ivan = uniq('ivan');
    await h.mount();
    await h.run((c) => c.register(ivan, `${ivan}@test.example`, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    const uid = h.ctx().user!.id;
    const bytes = new TextEncoder().encode('ivan file');
    const enc = await encryptDocument(bytes, { originalName: 'i.txt', mimeType: 'text/plain', size: bytes.length });
    await api.uploadDocumentBinary(new Blob([enc.sboxBytes as BlobPart]), {
      name: 'ifile', plaintextSize: bytes.length, formatVersion: 1, fileCount: 1,
      wrappedKeyOwner: await wrapOwnerKeyWithKek(await exportKeyToHex(enc.key), h.ctx().masterKek!, uid),
    });
    const incoming = await bob.shareNewDocument(ivan, 'for ivan before reset');
    expect(incoming.status).toBe(201);

    await resetPassword(`${ivan}@test.example`, NEW_PASSWORD);
    await h.unmount();
    h.cookieJar.clear();
    await h.mount();
    await h.run((c) => c.login(ivan, NEW_PASSWORD));
    await h.waitFor(() => h.ctx().vaultLockReason === 'password_mismatch');

    await expect(h.run((c) => c.startFreshVault('Wrong!Current1'))).rejects.toThrow(/Incorrect password/);
    // The server insists on the exact confirmation phrase, whatever the client does.
    const dummyWrap = (await v2Registration(NEW_PASSWORD)).vaultKeyWrap;
    await expect(api.resetVault({ authKey: await authKeyFor(NEW_PASSWORD) }, 'yes', dummyWrap)).rejects.toSatisfy(
      (e: unknown) => e instanceof ApiError && e.status === 400
    );
    // An upgraded account never accepts the raw password, even when it is the right one.
    await expect(api.resetVault({ password: NEW_PASSWORD }, 'DELETE MY VAULT', dummyWrap)).rejects.toSatisfy(
      (e: unknown) => e instanceof ApiError && e.status === 403
    );
    expect((await api.listDocuments()).documents).toHaveLength(1);

    const r = await h.run((c) => c.startFreshVault(NEW_PASSWORD));
    expect(r.deletedDocuments).toBe(1);
    await h.waitFor(() => h.ctx().isVaultUnlocked && h.ctx().pendingRecoveryKit !== null);
    expect((await api.listDocuments()).documents).toHaveLength(0);
    expect((await api.listSharedWithMe()).shares).toHaveLength(0);
    // Bob's own document is untouched, and he can share to Ivan's new key.
    expect(await getDatabase().prepare(`SELECT 1 FROM documents WHERE id = ?`).get(incoming.documentId)).toBeTruthy();
    const again = await bob.shareNewDocument(ivan, 'for ivan after reset');
    expect(again.status).toBe(201);
    expect(await openShared(again.documentId)).toBe('for ivan after reset');
  }, 120_000);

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
      api.rekeyVault({ credential: { authKey: await authKeyFor(PASSWORD) }, encryptedPrivateKey: kp!.encryptedPrivateKey, history: [], documents: [], recoveryKit: null })
    ).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 409);
    // A session alone cannot overwrite the vault's keys: the password is required.
    await expect(
      api.rekeyVault({ credential: { authKey: await authKeyFor('Wrong!Pass9') }, encryptedPrivateKey: kp!.encryptedPrivateKey, history: [], documents: [], recoveryKit: null })
    ).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 403);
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
    // The shares restored the vault key; they stay valid, so no new set has to be handed out.
    expect(result.newKit).toBeNull();
    expect(await api.getRecoveryKit()).toMatchObject({ kind: 'shamir', threshold: 2, shareCount: 3, confirmed: true });
    await h.waitFor(() => h.ctx().isVaultUnlocked);

    const { documents } = await api.listDocuments();
    expect(await unwrapOwnerKeyWithKek(documents[0].wrapped_key_owner, h.ctx().masterKek!, uid)).toBe(keyHex);
  }, 180_000);
});
