// @vitest-environment jsdom
/**
 * Session unlock end to end: the real AuthContext against a live server, with an in-memory
 * IndexedDB. Unmount + mount of the provider stands in for a page reload (sessionStorage and
 * IndexedDB survive it, React state does not).
 */
import 'fake-indexeddb/auto';
import '../helpers/webStorage';
import { describe, expect, it, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { startBrowserHarness, BrowserHarness } from '../helpers/browserHarness';
import { resetRateLimitStore } from '../../server/middleware';
import { clearVaultKek, loadVaultKek, touchVaultKek, VAULT_MAX_LIFETIME_MS } from '../../src/ui/context/vaultSessionStore';

const PASSWORD = 'Persist!Pass1';
const uniq = (p: string) => `${p}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

let h: BrowserHarness;

async function reload() {
  await h.unmount();
  await h.mount();
  await h.waitFor(() => h.ctx().authState !== 'loading');
}

async function signUp() {
  const name = uniq('pers');
  await h.mount();
  await h.run((c) => c.register(name, `${name}@test.example`, PASSWORD));
  await h.waitFor(() => h.ctx().isVaultUnlocked);
  return name;
}

describe('session unlock persistence (real AuthContext + live server)', () => {
  beforeAll(() => {
    resetRateLimitStore();
    h = startBrowserHarness();
  });
  afterAll(() => h.close());
  afterEach(async () => {
    await h.unmount();
    h.cookieJar.clear();
    await clearVaultKek();
    localStorage.clear();
    sessionStorage.clear();
    resetRateLimitStore();
  });

  it('a reload keeps the vault unlocked without asking for the password', async () => {
    await signUp();
    await reload();
    expect(h.ctx().user).not.toBeNull();
    expect(h.ctx().isVaultUnlocked).toBe(true);
  });

  it('reloading does not extend the 12-hour lifetime of the stored key', async () => {
    await signUp();
    const t0 = Date.now();
    const now = vi.spyOn(Date, 'now');
    try {
      // Active every 10 minutes for 12 hours (server session lasts 24 h, so it stays valid).
      for (let t = t0 + 10 * 60_000; t < t0 + VAULT_MAX_LIFETIME_MS; t += 10 * 60_000) {
        now.mockReturnValue(t);
        await touchVaultKek(h.ctx().user!.id);
      }
      now.mockReturnValue(t0 + VAULT_MAX_LIFETIME_MS - 60_000);
      await reload();
      expect(h.ctx().isVaultUnlocked).toBe(true);
      now.mockReturnValue(t0 + VAULT_MAX_LIFETIME_MS + 60_000);
      await reload();
      expect(h.ctx().isVaultUnlocked).toBe(false);
    } finally {
      now.mockRestore();
    }
  });

  it('with "Stay unlocked" off, a reload asks for the password again', async () => {
    await signUp();
    await h.run((c) => c.setRememberUnlock(false));
    expect(h.ctx().isVaultUnlocked).toBe(true); // this tab stays open
    await reload();
    expect(h.ctx().isVaultUnlocked).toBe(false);

    // Turning it back on stores the open key again.
    await h.run((c) => c.unlockVault(PASSWORD));
    await h.run((c) => c.setRememberUnlock(true));
    await reload();
    expect(h.ctx().isVaultUnlocked).toBe(true);
  });

  it('Lock and logout delete the stored key', async () => {
    const name = await signUp();
    await h.run(async (c) => c.lockVault());
    await reload();
    expect(h.ctx().user).not.toBeNull();
    expect(h.ctx().isVaultUnlocked).toBe(false);

    await h.run((c) => c.unlockVault(PASSWORD));
    await h.run((c) => c.logout());
    await h.run((c) => c.login(name, PASSWORD)); // fresh unlock stores a new key...
    await h.run((c) => c.logout()); // ...which logout removes
    h.cookieJar.clear();
    await reload();
    expect(h.ctx().user).toBeNull();
  });

  it('when the server session is gone, the stored key is deleted even before the next sign-in', async () => {
    await signUp();
    const uid = h.ctx().user!.id;
    expect(await loadVaultKek(uid)).not.toBeNull(); // stored by the unlock

    h.cookieJar.clear(); // session expired, or revoked from another device
    await reload();
    expect(h.ctx().user).toBeNull();
    // Same tab, marker intact: if anything were left, loadVaultKek would return it.
    expect(sessionStorage.getItem('securebox:vault-session')).toBeNull();
    sessionStorage.setItem('securebox:vault-session', '1');
    expect(await loadVaultKek(uid)).toBeNull();
  });
});
