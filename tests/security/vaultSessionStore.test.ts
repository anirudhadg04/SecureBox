// @vitest-environment jsdom
/**
 * The session-scoped vault key store: what may persist, for how long, and when it must be wiped.
 * fake-indexeddb stands in for the browser's IndexedDB; BroadcastChannel is Node's, which delivers
 * between instances in one process the way it does between tabs.
 */
import 'fake-indexeddb/auto';
import '../helpers/webStorage';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  answerSessionPeers,
  clearVaultKek,
  clearVaultKekIfExpired,
  getRememberUnlock,
  loadVaultKek,
  saveVaultKek,
  setRememberUnlock,
  touchVaultKek,
  VAULT_IDLE_TIMEOUT_MS,
  VAULT_MAX_LIFETIME_MS,
} from '../../src/ui/context/vaultSessionStore';

const MARKER = 'securebox:vault-session';
const newKek = (extractable = false) =>
  crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, extractable, ['encrypt', 'decrypt']) as Promise<CryptoKey>;

/** Proves a loaded key is the very key that was saved, without exporting it. */
async function sameKey(a: CryptoKey, b: CryptoKey): Promise<boolean> {
  const iv = new Uint8Array(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, a, new Uint8Array([1, 2, 3]));
  try {
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, b, ct);
    return true;
  } catch {
    return false;
  }
}

/** A reload keeps sessionStorage; a new tab or a fresh browser start does not. */
const simulateNewTab = () => sessionStorage.removeItem(MARKER);

afterEach(async () => {
  vi.restoreAllMocks();
  await clearVaultKek();
  localStorage.clear();
  sessionStorage.clear();
});

describe('vault session store', () => {
  it('survives a reload as the same non-extractable key', async () => {
    const kek = await newKek();
    await saveVaultKek('u1', kek);
    const loaded = await loadVaultKek('u1');
    expect(loaded).not.toBeNull();
    expect(loaded!.extractable).toBe(false);
    expect(await sameKey(kek, loaded!)).toBe(true);
  });

  it('never stores an extractable key', async () => {
    await saveVaultKek('u1', await newKek(true));
    expect(await loadVaultKek('u1')).toBeNull();
  });

  it('is bound to the account that unlocked it', async () => {
    await saveVaultKek('u1', await newKek());
    expect(await loadVaultKek('u2')).toBeNull();
    expect(await loadVaultKek('u1')).toBeNull(); // wiped, not just hidden
  });

  it('"Stay unlocked" off: nothing is stored, and turning it off deletes what was', async () => {
    expect(getRememberUnlock()).toBe(true); // default on
    await saveVaultKek('u1', await newKek());
    await setRememberUnlock(false);
    expect(getRememberUnlock()).toBe(false);
    expect(await loadVaultKek('u1')).toBeNull();
    await saveVaultKek('u1', await newKek());
    expect(await loadVaultKek('u1')).toBeNull();
  });

  it('expires after the idle timeout', async () => {
    // Pin the clock before saving, so the stored timestamps and the checks share one time base.
    const t0 = Date.now();
    const now = vi.spyOn(Date, 'now').mockReturnValue(t0);
    await saveVaultKek('u1', await newKek());
    now.mockReturnValue(t0 + VAULT_IDLE_TIMEOUT_MS + 1);
    expect(await loadVaultKek('u1')).toBeNull();
  });

  it('activity extends the idle deadline but never past the absolute lifetime', async () => {
    const t0 = Date.now();
    const now = vi.spyOn(Date, 'now').mockReturnValue(t0);
    await saveVaultKek('u1', await newKek());
    // Active every 10 minutes for almost 12 hours: still usable.
    for (let t = t0; t < t0 + VAULT_MAX_LIFETIME_MS - 60_000; t += 10 * 60_000) {
      now.mockReturnValue(t);
      await touchVaultKek('u1');
    }
    now.mockReturnValue(t0 + VAULT_MAX_LIFETIME_MS - 30_000);
    expect(await loadVaultKek('u1')).not.toBeNull();
    // Past the absolute lifetime, activity no longer helps.
    now.mockReturnValue(t0 + VAULT_MAX_LIFETIME_MS + 1);
    await touchVaultKek('u1');
    expect(await loadVaultKek('u1')).toBeNull();
  });

  it('a fresh browser start (no marker, no open tab) wipes the key', async () => {
    await saveVaultKek('u1', await newKek());
    simulateNewTab();
    expect(await loadVaultKek('u1')).toBeNull();
    sessionStorage.setItem(MARKER, '1');
    expect(await loadVaultKek('u1')).toBeNull(); // gone for good
  });

  it('a new tab next to an unlocked tab reuses the key instead of wiping it', async () => {
    const kek = await newKek();
    await saveVaultKek('u1', kek);
    const stop = answerSessionPeers((uid) => uid === 'u1');
    try {
      simulateNewTab();
      const loaded = await loadVaultKek('u1');
      expect(loaded && (await sameKey(kek, loaded))).toBe(true);
      expect(sessionStorage.getItem(MARKER)).toBe('1'); // this tab now carries the session
    } finally {
      stop();
    }
  });

  it('an open tab whose vault is locked does not vouch for the session', async () => {
    await saveVaultKek('u1', await newKek());
    const stop = answerSessionPeers(() => false);
    try {
      simulateNewTab();
      expect(await loadVaultKek('u1')).toBeNull();
    } finally {
      stop();
    }
  });

  it('an open tab unlocked for a different account does not vouch', async () => {
    await saveVaultKek('u1', await newKek());
    const stop = answerSessionPeers((uid) => uid === 'u2');
    try {
      simulateNewTab();
      expect(await loadVaultKek('u1')).toBeNull();
    } finally {
      stop();
    }
  });

  it('an idle lock keeps a still-valid key for other tabs but removes an expired one', async () => {
    const t0 = Date.now();
    const now = vi.spyOn(Date, 'now').mockReturnValue(t0);
    await saveVaultKek('u1', await newKek());
    await clearVaultKekIfExpired();
    expect(await loadVaultKek('u1')).not.toBeNull();
    now.mockReturnValue(t0 + VAULT_IDLE_TIMEOUT_MS + 1);
    await clearVaultKekIfExpired();
    vi.restoreAllMocks();
    expect(await loadVaultKek('u1')).toBeNull();
  });

  it('rejects records written before the absolute lifetime existed', async () => {
    const kek = await newKek();
    await saveVaultKek('u1', kek);
    // Rewrite the record in the old shape (no hardExpiresAt).
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open('securebox-session', 1);
      req.onsuccess = () => {
        const tx = req.result.transaction('vault', 'readwrite');
        tx.objectStore('vault').put({ userId: 'u1', kek, expiresAt: Date.now() + 60_000 }, 'kek');
        tx.oncomplete = () => {
          req.result.close();
          resolve();
        };
        tx.onerror = () => reject(tx.error);
      };
    });
    expect(await loadVaultKek('u1')).toBeNull();
  });
});
