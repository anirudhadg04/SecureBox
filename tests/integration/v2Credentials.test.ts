// @vitest-environment jsdom
/**
 * v2 credentials: the browser derives authKey (sent) and a wrapping key (never sent) from the
 * password with Argon2id, and the vault is protected by a random vault key. These tests check the
 * password never reaches the server, legacy accounts and vaults migrate on sign-in, and pre-login
 * does not reveal which accounts exist.
 */
import { describe, expect, it, beforeAll, afterAll, afterEach } from 'vitest';
import crypto from 'crypto';
import { startBrowserHarness, BrowserHarness, realFetch } from '../helpers/browserHarness';
import { getDatabase } from '../../server/db';
import { hashPassword, verifyPassword } from '../../server/crypto';
import { resetRateLimitStore } from '../../server/middleware';
import { api } from '../../src/services/api';
import { encryptDocument } from '../../src/core/crypto/service';
import { exportKeyToHex } from '../../src/core/crypto/keyUtils';
import {
  deriveMasterKek,
  deriveMasterKekBytes,
  exportKeyToJwk,
  generateSharingKeyPair,
  unwrapOwnerKeyWithKek,
  wrapOwnerKeyWithKek,
  wrapPrivateJwkWithKek,
} from '../../src/core/crypto/sharingKeyUtils';
import { openKekWithRecovery, parseRecoveryCode, sealKekForRecovery, generateRecoverySecret, formatRecoveryCode } from '../../src/core/recovery/recoveryKit';
import { derivePasswordKeys } from '../../src/core/crypto/passwordKdf';
import { loginBody, registrationBody, v2Registration } from '../helpers/v2Auth';

const PASSWORD = 'V2Creds!Pass1';
const uniq = (p: string) => `${p}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

let h: BrowserHarness;

/** Records every JSON request body the app sends while `fn` runs. */
async function captureBodies<T>(fn: () => Promise<T>): Promise<{ result: T; bodies: Array<{ url: string; body: string }> }> {
  const bodies: Array<{ url: string; body: string }> = [];
  const inner = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    if (typeof init.body === 'string') bodies.push({ url: String(input), body: init.body });
    return inner(input, init);
  }) as typeof fetch;
  try {
    return { result: await fn(), bodies };
  } finally {
    globalThis.fetch = inner;
  }
}

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  realFetch(`${h.baseUrl}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });

describe('v2 credentials (real AuthContext + live server)', () => {
  beforeAll(() => {
    resetRateLimitStore();
    h = startBrowserHarness();
  });
  afterAll(() => h.close());
  afterEach(async () => {
    await h.unmount();
    h.cookieJar.clear();
    resetRateLimitStore();
  });

  it('the password itself never leaves the browser: sign-up, sign-in, unlock and recovery setup', async () => {
    const name = uniq('nopw');
    await h.mount();
    const { bodies } = await captureBodies(async () => {
      await h.run((c) => c.register(name, `${name}@test.example`, PASSWORD));
      await h.waitFor(() => h.ctx().isVaultUnlocked);
      await h.run((c) => c.logout());
      await h.run((c) => c.login(name, PASSWORD));
      await h.waitFor(() => h.ctx().isVaultUnlocked);
      await h.run(async (c) => c.lockVault());
      await h.run((c) => c.unlockVault(PASSWORD));
      await h.run((c) => c.createRecoveryKit(PASSWORD, { mode: 'code' }));
    });
    expect(bodies.length).toBeGreaterThan(5);
    for (const { url, body } of bodies) expect(body, url).not.toContain(PASSWORD);

    // The server stores a hash of authKey; it cannot test password guesses against it without Argon2id.
    const row = await getDatabase().prepare(`SELECT password_hash, password_salt, auth_kdf, vault_key_wrap FROM users WHERE username = ?`).get(name) as {
      password_hash: string; password_salt: string; auth_kdf: string; vault_key_wrap: string;
    };
    expect(await verifyPassword(PASSWORD, row.password_salt, row.password_hash)).toBe(false);
    expect(JSON.parse(row.auth_kdf)).toMatchObject({ algorithm: 'argon2id' });
    expect(JSON.parse(row.vault_key_wrap).wrapped).toBeTruthy();

    // A legacy-style key derived from the password does not open the vault: the vault key is random.
    const uid = h.ctx().user!.id;
    const kp = await api.getMyKeypair();
    const { unwrapPrivateJwkWithKek } = await import('../../src/core/crypto/sharingKeyUtils');
    await expect(unwrapPrivateJwkWithKek(kp!.encryptedPrivateKey, await deriveMasterKek(PASSWORD, uid), uid)).rejects.toThrow();
  }, 120_000);

  it('a legacy account and vault are upgraded on the next sign-in, keeping documents and replacing the old code', async () => {
    const name = uniq('legacy');
    const uid = crypto.randomUUID();
    const now = Date.now();
    const { hash, salt } = await hashPassword(PASSWORD);
    await getDatabase()
      .prepare(`INSERT INTO users (id, username, email, password_hash, password_salt, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(uid, name, `${name}@test.example`, hash, salt, now, now);

    // Set the account up as the old app did: everything under the password-derived KEK.
    const legacyLogin = await post('/api/auth/login', { identifier: name, password: PASSWORD });
    expect(legacyLogin.status).toBe(200);
    const { csrfToken } = await legacyLogin.json();
    const auth = { Cookie: legacyLogin.headers.getSetCookie().map((c) => c.split(';')[0]).join('; '), 'X-SecureBox-CSRF': csrfToken };
    const legacyKek = await deriveMasterKek(PASSWORD, uid);
    const pair = await generateSharingKeyPair();
    expect(
      (await post('/api/sharing/keypair', {
        publicKeyJwk: await exportKeyToJwk(pair.publicKey),
        encryptedPrivateKey: await wrapPrivateJwkWithKek(await exportKeyToJwk(pair.privateKey), legacyKek, uid),
      }, auth)).status
    ).toBeLessThan(300);
    const bytes = new TextEncoder().encode('legacy notes');
    const enc = await encryptDocument(bytes, { originalName: 'l.txt', mimeType: 'text/plain', size: bytes.length });
    const keyHex = await exportKeyToHex(enc.key);
    const up = await post('/api/documents', {
      name: 'legacy', ciphertextBase64: Buffer.from(enc.sboxBytes).toString('base64'), plaintextSize: bytes.length, formatVersion: 1,
      wrappedKeyOwner: await wrapOwnerKeyWithKek(keyHex, legacyKek, uid),
    }, auth);
    expect(up.status).toBe(201);
    // A second document sits in Recently deleted: migration must re-key it too.
    const trashed = await post('/api/documents', {
      name: 'trashed', ciphertextBase64: Buffer.from(enc.sboxBytes).toString('base64'), plaintextSize: bytes.length, formatVersion: 1,
      wrappedKeyOwner: await wrapOwnerKeyWithKek(keyHex, legacyKek, uid),
    }, auth);
    const trashedId = (await trashed.json()).id as string;
    expect((await realFetch(`${h.baseUrl}/api/documents/${trashedId}`, { method: 'DELETE', headers: auth })).status).toBe(200);
    const secret = generateRecoverySecret();
    const oldCode = await formatRecoveryCode(secret);
    const legacyKekBytes = await deriveMasterKekBytes(PASSWORD, uid);
    expect((await realFetch(`${h.baseUrl}/api/recovery/kit`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json', ...auth },
      body: JSON.stringify({ wrappedKek: await sealKekForRecovery(legacyKekBytes, secret, uid), kind: 'code' }),
    })).status).toBeLessThan(300);

    // Pre-login says "legacy", so the browser sends the password exactly once, to sign in and upgrade.
    expect(await (await post('/api/auth/prelogin', { identifier: name })).json()).toEqual({ kdf: { algorithm: 'legacy' } });
    await h.mount();
    const { bodies } = await captureBodies(async () => {
      await h.run((c) => c.login(name, PASSWORD));
      await h.waitFor(() => h.ctx().isVaultUnlocked && h.ctx().pendingRecoveryKit !== null);
    });
    expect(bodies.filter((b) => b.body.includes(PASSWORD)).map((b) => new URL(b.url, h.baseUrl).pathname).sort()).toEqual([
      '/api/auth/login',
      '/api/auth/upgrade-auth',
    ]);

    const row = await getDatabase().prepare(`SELECT auth_kdf, vault_key_wrap FROM users WHERE id = ?`).get(uid) as { auth_kdf: string | null; vault_key_wrap: string | null };
    expect(row.auth_kdf).not.toBeNull();
    expect(row.vault_key_wrap).not.toBeNull();

    // The document key is now under the random vault key, not the password-derived one.
    const { documents } = await api.listDocuments();
    expect(await unwrapOwnerKeyWithKek(documents[0].wrapped_key_owner, h.ctx().masterKek!, uid)).toBe(keyHex);
    await expect(unwrapOwnerKeyWithKek(documents[0].wrapped_key_owner, legacyKek, uid)).rejects.toThrow();
    const [deleted] = (await api.listDeletedDocuments()).documents;
    expect(await unwrapOwnerKeyWithKek(deleted.wrapped_key_owner, h.ctx().masterKek!, uid)).toBe(keyHex);
    // The pre-upgrade keys are kept as a restore point for 7 days.
    expect((await api.listRestorePoints()).map((p) => p.reason)).toEqual(['rekey']);

    // The old code sealed the legacy KEK, so it was replaced; the new one opens the vault key.
    const kit = await api.getRecoveryKit();
    await expect(openKekWithRecovery(kit!.wrappedKek, await parseRecoveryCode(oldCode), uid)).rejects.toThrow();
    const newCode = (h.ctx().pendingRecoveryKit as { code: string }).code;
    expect((await openKekWithRecovery(kit!.wrappedKek, await parseRecoveryCode(newCode), uid)).length).toBe(32);

    // The raw password no longer signs in; the v2 flow does, and unlocks the vault directly.
    expect((await post('/api/auth/login', { identifier: name, password: PASSWORD })).status).toBe(401);
    expect((await post('/api/auth/upgrade-auth', { password: PASSWORD, authKey: 'ab'.repeat(32), kdf: JSON.parse(row.auth_kdf!) }, auth)).status).toBe(409);
    await h.run((c) => c.logout());
    await h.run((c) => c.login(name, PASSWORD));
    await h.waitFor(() => h.ctx().isVaultUnlocked);
    expect(h.ctx().vaultLockReason).toBeNull();
  }, 120_000);

  it('pre-login answers unknown identifiers with stable, real-looking parameters', async () => {
    const name = uniq('pre');
    const reg = await v2Registration(PASSWORD);
    expect((await post('/api/auth/register', registrationBody(name, `${name}@test.example`, reg))).status).toBe(201);

    const ask = async (identifier: string) => (await (await post('/api/auth/prelogin', { identifier })).json()).kdf;
    const real = await ask(name);
    expect(real).toEqual(reg.kdf);
    expect(await ask(`  ${name.toUpperCase()} `)).toEqual(real);

    const ghost = await ask('nobody-at-all@test.example');
    expect(Object.keys(ghost).sort()).toEqual(Object.keys(real).sort());
    expect(ghost.algorithm).toBe('argon2id');
    expect(await ask('NOBODY-AT-ALL@test.example')).toEqual(ghost);
    expect((await ask('someone-else@test.example')).salt).not.toBe(ghost.salt);

    // A wrong password derives a wrong authKey and gets the same answer as an unknown account.
    const wrong = await post('/api/auth/login', await loginBody(h.baseUrl, name, 'Not!ThePass1'));
    const unknown = await post('/api/auth/login', { identifier: 'nobody-at-all@test.example', authKey: (await derivePasswordKeys('x', ghost)).authKey });
    expect([wrong.status, unknown.status]).toEqual([401, 401]);
    expect(await wrong.json()).toEqual(await unknown.json());
    // Upgraded accounts refuse the raw password even when it is right.
    expect((await post('/api/auth/login', { identifier: name, password: PASSWORD })).status).toBe(401);
    expect((await post('/api/auth/login', await loginBody(h.baseUrl, name, PASSWORD))).status).toBe(200);
  }, 60_000);

  it('the server rejects weak or malformed KDF parameters at sign-up', async () => {
    const name = uniq('weak');
    const reg = await v2Registration(PASSWORD);
    const weak = { ...reg.kdf, memoryKiB: 1024 };
    const res = await post('/api/auth/register', { ...registrationBody(name, `${name}@test.example`, reg), kdf: weak });
    expect(res.status).toBe(400);
    const badKey = await post('/api/auth/register', { ...registrationBody(name, `${name}@test.example`, reg), authKey: 'not-hex' });
    expect(badKey.status).toBe(400);
    expect(await getDatabase().prepare(`SELECT 1 FROM users WHERE username = ?`).get(name)).toBeUndefined();
  });
});
