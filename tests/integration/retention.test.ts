// @vitest-environment jsdom
/**
 * Retention (Fix 2): nothing a session, or someone who took over the account, does destroys data
 * at once. Deletes are soft for 7 days, overwritten key material becomes a restore point, and
 * restoring swaps state rather than discarding it.
 */
import { describe, expect, it, beforeAll, afterAll, afterEach } from 'vitest';
import { startBrowserHarness, BrowserHarness, realFetch } from '../helpers/browserHarness';
import { getDatabase } from '../../server/db';
import { resetRateLimitStore } from '../../server/middleware';
import { MailMessage, setMailSenderForTesting } from '../../server/mailer';
import { MAX_RESTORE_POINTS, purgeExpired, RETENTION_MS } from '../../server/retention';
import { api, ApiError } from '../../src/services/api';
import { shareContextInfo } from '../../src/ui/context/AuthContext';
import { encryptDocument } from '../../src/core/crypto/service';
import { exportKeyToHex } from '../../src/core/crypto/keyUtils';
import { exportKeyToJwk, unwrapOwnerKeyWithKek, wrapKeyForRecipient, wrapOwnerKeyWithKek, wrapPrivateJwkWithKek } from '../../src/core/crypto/sharingKeyUtils';
import { openKekWithRecovery, parseRecoveryCode } from '../../src/core/recovery/recoveryKit';
import { registrationBody, resetBody, v2Registration, vaultKek } from '../helpers/v2Auth';

const PASSWORD = 'Retention!Pass1';
const ATTACKER_PASSWORD = 'Attacker!Pass2';
const OWNER_AGAIN = 'Retention!Pass3';
const uniq = (p: string) => `${p}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
const DAY = 24 * 60 * 60 * 1000;

let h: BrowserHarness;
let outbox: MailMessage[] = [];

async function resetPasswordByEmail(email: string, newPassword: string) {
  process.env.SECUREBOX_DEV_RESET_PREVIEW = 'true';
  try {
    const fp = await realFetch(`${h.baseUrl}/api/auth/forgot-password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email }),
    });
    const { devResetToken } = await fp.json();
    const rp = await realFetch(`${h.baseUrl}/api/auth/reset-password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(await resetBody(devResetToken, newPassword)),
    });
    expect(rp.status).toBe(200);
  } finally {
    delete process.env.SECUREBOX_DEV_RESET_PREVIEW;
  }
}

/**
 * Opens the confirmation link emailed at sign-up (mail is on in this file, so the vault requires a
 * confirmed email), then drops that message so assertions about later mail are unaffected.
 */
async function confirmEmail(email: string) {
  const isConfirmation = (m: MailMessage) => m.to === email && m.subject === 'Confirm your SecureBox email';
  for (let i = 0; i < 50 && !outbox.some(isConfirmation); i++) await new Promise((r) => setTimeout(r, 10));
  const mail = outbox.find(isConfirmation);
  expect(mail).toBeDefined();
  const token = decodeURIComponent(mail!.text.match(/#verify-email=([A-Za-z0-9%_-]+)/)![1]);
  const res = await realFetch(`${h.baseUrl}/api/auth/verify-email`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token }),
  });
  expect(res.status).toBe(200);
  outbox = outbox.filter((m) => !isConfirmation(m));
}

/** Signs up in the browser and stores one document; returns its id and key. */
async function signUpWithDocument(name: string, text = 'retained notes') {
  await h.mount();
  await h.run((c) => c.register(name, `${name}@test.example`, PASSWORD));
  await h.waitFor(() => h.ctx().isVaultUnlocked);
  await confirmEmail(`${name}@test.example`);
  const uid = h.ctx().user!.id;
  const bytes = new TextEncoder().encode(text);
  const enc = await encryptDocument(bytes, { originalName: 'n.txt', mimeType: 'text/plain', size: bytes.length });
  const keyHex = await exportKeyToHex(enc.key);
  const { id } = await api.uploadDocumentBinary(new Blob([enc.sboxBytes as BlobPart]), {
    name: 'notes', plaintextSize: bytes.length, formatVersion: 1, fileCount: 1,
    wrappedKeyOwner: await wrapOwnerKeyWithKek(keyHex, h.ctx().masterKek!, uid),
  });
  return { uid, docId: id, keyHex, enc };
}

async function switchAccount(identifier: string, password: string) {
  await h.unmount();
  h.cookieJar.clear();
  await h.mount();
  await h.run((c) => c.login(identifier, password));
  await h.waitFor(() => h.ctx().authState === 'authenticated' && (h.ctx().isVaultUnlocked || h.ctx().vaultLockReason === 'password_mismatch'));
}

const storedPath = async (docId: string) =>
  ((await getDatabase().prepare(`SELECT storage_path FROM documents WHERE id = ?`).get(docId)) as { storage_path: string } | undefined)?.storage_path;
/** Encrypted bytes held for a document (chunks in the database). */
const storedChunks = async (docId: string) =>
  ((await getDatabase().prepare(`SELECT COUNT(*) AS n FROM document_chunks WHERE document_id = ?`).get(docId)) as { n: number }).n;

describe('Retention: soft delete, restore points, purge', () => {
  beforeAll(() => {
    resetRateLimitStore();
    setMailSenderForTesting(async (m) => void outbox.push(m));
    h = startBrowserHarness();
  });
  afterAll(() => {
    setMailSenderForTesting(null);
    h.close();
  });
  afterEach(async () => {
    await h.unmount();
    h.cookieJar.clear();
    outbox = [];
    resetRateLimitStore();
  });

  it('a deleted document disappears for owner and recipients, can be restored, and is purged after 7 days', async () => {
    // A recipient with a keypair, driven by plain fetch.
    const bobName = uniq('rbob');
    const bobReg = await v2Registration(PASSWORD);
    const bobRes = await realFetch(`${h.baseUrl}/api/auth/register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(registrationBody(bobName, `${bobName}@test.example`, bobReg)),
    });
    const bobBody = await bobRes.json();
    await confirmEmail(`${bobName}@test.example`);
    const bobHeaders = { 'Content-Type': 'application/json', Cookie: bobRes.headers.getSetCookie().map((c) => c.split(';')[0]).join('; '), 'X-SecureBox-CSRF': bobBody.csrfToken };
    const bobPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    await realFetch(`${h.baseUrl}/api/sharing/keypair`, {
      method: 'POST', headers: bobHeaders,
      body: JSON.stringify({ publicKeyJwk: await exportKeyToJwk(bobPair.publicKey), encryptedPrivateKey: await wrapPrivateJwkWithKek(await exportKeyToJwk(bobPair.privateKey), await vaultKek(bobReg), bobBody.user.id) }),
    });

    const { docId, enc } = await signUpWithDocument(uniq('rdel'));
    const lookup = await api.getRecipientPublicKey(bobName);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', enc.key));
    const wrapped = await wrapKeyForRecipient(raw, lookup.publicKeyJwk, shareContextInfo(docId, lookup.userId));
    await api.shareDocument({ documentId: docId, recipientUsername: bobName, wrappedKeyRecipient: wrapped.wrappedKeyBase64, ephemeralPublicKeyJwk: wrapped.ephemeralPublicKeyJwk, recipientKeyVersion: lookup.keyVersion });
    const bobShares = async () => (await (await realFetch(`${h.baseUrl}/api/sharing/shared-with-me`, { headers: bobHeaders })).json()).shares as unknown[];
    expect(await bobShares()).toHaveLength(1);

    const usageBefore = (await api.listDocuments()).usageBytes;
    await api.deleteDocument(docId);
    const listed = await api.listDocuments();
    expect(listed.documents).toHaveLength(0);
    expect(listed.usageBytes).toBe(usageBefore - (await api.listDeletedDocuments()).documents[0].ciphertext_size);
    expect(await bobShares()).toHaveLength(0);
    expect((await realFetch(`${h.baseUrl}/api/documents/${docId}/download`, { headers: bobHeaders })).status).toBe(404);
    await expect(api.downloadDocumentBlob(docId)).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 404);
    await expect(api.deleteDocument(docId)).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 404);

    await api.restoreDocument(docId);
    expect((await api.listDocuments()).documents.map((d) => d.id)).toEqual([docId]);
    expect(await bobShares()).toHaveLength(1);

    // Delete again; purging before 7 days keeps it, after removes the row and the file.
    await api.deleteDocument(docId);
    expect(await storedChunks(docId)).toBeGreaterThan(0);
    await purgeExpired(Date.now() + 6 * DAY);
    expect(await storedPath(docId)).toBeDefined();
    await purgeExpired(Date.now() + RETENTION_MS + DAY);
    expect(await storedPath(docId)).toBeUndefined();
    expect(await storedChunks(docId)).toBe(0);
    await expect(api.restoreDocument(docId)).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 404);
  }, 120_000);

  it('a stolen session cannot overwrite wrapped document keys or the sharing private key', async () => {
    const { uid, docId } = await signUpWithDocument(uniq('rpatch'));
    const garbage = await wrapOwnerKeyWithKek('00'.repeat(32), await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']), uid);
    await expect(api.updateDocumentWrappedKey(docId, garbage)).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 409);
    const kp = await api.getMyKeypair();
    await expect(api.saveSharingKeypair({ publicKeyJwk: kp!.publicKeyJwk, encryptedPrivateKey: garbage })).rejects.toSatisfy(
      (e: unknown) => e instanceof ApiError && e.status === 409
    );
    expect((await api.getMyKeypair())!.encryptedPrivateKey).toBe(kp!.encryptedPrivateKey);
  }, 60_000);

  it('replacing a confirmed recovery code keeps the old one restorable', async () => {
    const { uid } = await signUpWithDocument(uniq('rkit'));
    await h.waitFor(() => h.ctx().pendingRecoveryKit !== null);
    const firstCode = (h.ctx().pendingRecoveryKit as { code: string }).code;
    await h.run((c) => c.confirmPendingRecoveryKit());
    expect(await api.listRestorePoints()).toEqual([]);

    await h.run((c) => c.createRecoveryKit(PASSWORD, { mode: 'code' }));
    const points = await api.listRestorePoints();
    expect(points.map((p) => p.reason)).toEqual(['recovery_kit_replaced']);
    expect(outbox.map((m) => m.subject)).toContain('Your SecureBox recovery code changed');

    await expect(h.run((c) => c.restoreRestorePoint('Wrong!Pass9', points[0].id))).rejects.toThrow(/Incorrect password/);
    const r = await h.run((c) => c.restoreRestorePoint(PASSWORD, points[0].id));
    expect(r.unlocked).toBe(true);
    const kit = await api.getRecoveryKit();
    expect(kit!.confirmed).toBe(true);
    expect((await openKekWithRecovery(kit!.wrappedKek, await parseRecoveryCode(firstCode), uid)).length).toBe(32);
    // The code it replaced is itself a restore point now.
    expect((await api.listRestorePoints()).map((p) => p.reason)).toEqual(['restore']);
  }, 60_000);

  it('account takeover: an attacker resets the password and clears the vault; the owner gets everything back', async () => {
    const owner = uniq('rtake');
    const email = `${owner}@test.example`;
    const { uid, docId, keyHex } = await signUpWithDocument(owner, 'owner secrets');
    await h.waitFor(() => h.ctx().pendingRecoveryKit !== null);
    const code = (h.ctx().pendingRecoveryKit as { code: string }).code;
    await h.run((c) => c.confirmPendingRecoveryKit());

    // The attacker controls the inbox: resets the password, signs in, and starts over.
    await resetPasswordByEmail(email, ATTACKER_PASSWORD);
    await switchAccount(owner, ATTACKER_PASSWORD);
    expect(h.ctx().vaultLockReason).toBe('password_mismatch');
    outbox = [];
    const wiped = await h.run((c) => c.startFreshVault(ATTACKER_PASSWORD));
    expect(wiped.deletedDocuments).toBe(1);
    expect((await api.listDocuments()).documents).toHaveLength(0);
    expect(outbox.map((m) => [m.to, m.subject])).toContainEqual([email, 'Your SecureBox vault was cleared']);
    for (const m of outbox) expect(m.text).not.toMatch(/SBRC-|notes/);
    // Nothing was deleted: the encrypted bytes are still stored, hidden in a restore point.
    expect(await storedChunks(docId)).toBeGreaterThan(0);

    // The owner takes the account back with their own reset, and finds the attacker's vault.
    await resetPasswordByEmail(email, OWNER_AGAIN);
    await switchAccount(owner, OWNER_AGAIN);
    expect(h.ctx().vaultLockReason).toBe('password_mismatch');
    const points = await api.listRestorePoints();
    const vaultPoint = points.find((p) => p.reason === 'vault_reset')!;
    expect(vaultPoint.documentCount).toBe(1);

    // Restore the original vault: its key is sealed under the original password, so it stays
    // locked, and the original recovery code (restored with it) moves it to the new password.
    const restored = await h.run((c) => c.restoreRestorePoint(OWNER_AGAIN, vaultPoint.id));
    expect(restored).toEqual({ documents: 1, unlocked: false });
    const secret = await parseRecoveryCode(code);
    await h.run((c) => c.recoverVault(OWNER_AGAIN, secret));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    const { documents } = await api.listDocuments();
    expect(documents.map((d) => d.id)).toEqual([docId]);
    expect(await unwrapOwnerKeyWithKek(documents[0].wrapped_key_owner, h.ctx().masterKek!, uid)).toBe(keyHex);
  }, 180_000);

  it('a mistaken "start over" is undone in one step, and expired restore points are purged with their files', async () => {
    const name = uniq('rundo');
    const { docId } = await signUpWithDocument(name);
    await h.run((c) => c.startFreshVault(PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    const [point] = await api.listRestorePoints();
    expect(point).toMatchObject({ reason: 'vault_reset', documentCount: 1 });

    // Same password, so the restored vault opens straight away; the empty vault is not kept.
    const r = await h.run((c) => c.restoreRestorePoint(PASSWORD, point.id));
    expect(r).toEqual({ documents: 1, unlocked: true });
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    expect((await api.listDocuments()).documents.map((d) => d.id)).toEqual([docId]);
    expect(await api.listRestorePoints()).toEqual([]);

    // Start over again and let the restore point expire.
    await h.run((c) => c.startFreshVault(PASSWORD));
    expect(await storedChunks(docId)).toBeGreaterThan(0);
    await purgeExpired(Date.now() + RETENTION_MS + DAY);
    expect(await storedPath(docId)).toBeUndefined();
    expect(await storedChunks(docId)).toBe(0);
    expect(await api.listRestorePoints()).toEqual([]);
  }, 120_000);

  it('restore points are capped: further destructive changes are refused, old points are never dropped', async () => {
    const { uid } = await signUpWithDocument(uniq('rcap'));
    await h.waitFor(() => h.ctx().pendingRecoveryKit !== null);
    await h.run((c) => c.confirmPendingRecoveryKit());
    await h.run((c) => c.createRecoveryKit(PASSWORD, { mode: 'code' }));
    const [real] = await api.listRestorePoints();
    await h.run((c) => c.confirmPendingRecoveryKit());
    const now = Date.now();
    const ins = await getDatabase().prepare(`INSERT INTO vault_archives (id, user_id, reason, snapshot, document_count, created_at, purge_at) VALUES (?, ?, 'recovery_kit_replaced', '{"kit":null}', 0, ?, ?)`);
    for (let i = 1; i < MAX_RESTORE_POINTS; i++) ins.run(`filler-${uid}-${i}`, uid, now - i, now + RETENTION_MS);
    outbox = [];
    await expect(api.deleteRecoveryKit()).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 429);
    expect(await api.getRecoveryKit()).not.toBeNull();
    expect(outbox).toHaveLength(0);
    // The genuine restore point is still there, and restoring it is allowed at the cap.
    expect((await api.listRestorePoints()).some((p) => p.id === real.id)).toBe(true);
    await h.run((c) => c.restoreRestorePoint(PASSWORD, real.id));
  }, 60_000);

  it('deleted files do not count toward the quota, but live + deleted is capped at twice the quota', async () => {
    const { uid } = await signUpWithDocument(uniq('rquota'));
    await getDatabase().prepare(`UPDATE users SET storage_quota_bytes = 3000 WHERE id = ?`).run(uid);
    await getDatabase().prepare(`UPDATE documents SET ciphertext_size = 2500 WHERE owner_id = ?`).run(uid);
    const upload = async () => {
      const bytes = new TextEncoder().encode('x');
      const enc = await encryptDocument(bytes, { originalName: 'x.txt', mimeType: 'text/plain', size: 1 });
      return api.uploadDocumentBinary(new Blob([enc.sboxBytes as BlobPart]), {
        name: 'x', plaintextSize: 1, formatVersion: 1, fileCount: 1,
        wrappedKeyOwner: await wrapOwnerKeyWithKek(await exportKeyToHex(enc.key), h.ctx().masterKek!, uid),
      });
    };
    const [doc] = (await api.listDocuments()).documents;
    await api.deleteDocument(doc.id); // 2500 hidden, 0 live
    const small = await upload(); // fits: live small, total < 6000
    await getDatabase().prepare(`UPDATE documents SET ciphertext_size = 3450 WHERE id = ?`).run(small.id);
    await api.deleteDocument(small.id); // 5950 hidden: any upload now passes 2x quota (6000)
    await expect(upload()).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 413 && /Recently deleted/.test(e.message));
    // Restoring must fit the quota for live files.
    await api.restoreDocument(doc.id);
    await expect(api.restoreDocument(small.id)).rejects.toSatisfy((e: unknown) => e instanceof ApiError && e.status === 413);
  }, 60_000);
});
