/**
 * Keeps the unlocked vault KEK across page reloads for the current browser session only.
 *
 * The key is a non-extractable CryptoKey stored in IndexedDB: page script can use it but never
 * export its bytes. The browser still writes the key material to the profile on disk, so exposure
 * is bounded (see SECURITY.md, "Session unlock"):
 *  - an idle deadline (pushed forward by activity) and an absolute lifetime from unlock,
 *  - a sessionStorage marker: a tab without it (a fresh browser start) deletes the record unless
 *    another open tab confirms it currently has the vault unlocked,
 *  - deletion on logout, Lock, and whenever the server reports no live session,
 *  - a per-browser opt-out ("Stay unlocked when I refresh"), which keeps the key in memory only.
 *
 * Every function fails closed and quietly: without IndexedDB (or in private modes that block
 * it) the vault simply asks for the password again after a reload.
 */

const DB_NAME = 'securebox-session';
const STORE = 'vault';
const RECORD_KEY = 'kek';
const SESSION_MARKER = 'securebox:vault-session';
const REMEMBER_PREF = 'securebox:remember-unlock';
const PEER_CHANNEL = 'securebox-vault-session';

export const VAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
/** However active the user is, a stored key never outlives this; a reload then asks again. */
export const VAULT_MAX_LIFETIME_MS = 12 * 60 * 60 * 1000;
/** How long a new tab waits for an open tab to vouch for the session. */
export const PEER_TIMEOUT_MS = 300;

interface StoredKek {
  userId: string;
  kek: CryptoKey;
  expiresAt: number;
  /** Absolute deadline set at unlock; never extended. */
  hardExpiresAt: number;
}

function available(): boolean {
  return typeof indexedDB !== 'undefined' && typeof sessionStorage !== 'undefined';
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function withStore<T>(mode: IDBTransactionMode, fn: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = fn(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

const readRecord = () => withStore<StoredKek | undefined>('readonly', (s) => s.get(RECORD_KEY));

function isUsable(record: StoredKek | undefined, userId: string, now = Date.now()): record is StoredKek {
  return (
    !!record &&
    record.userId === userId &&
    record.expiresAt > now &&
    typeof record.hardExpiresAt === 'number' &&
    record.hardExpiresAt > now &&
    record.kek instanceof CryptoKey
  );
}

/** Per-browser preference; defaults to on. Off means the key is kept in memory only. */
export function getRememberUnlock(): boolean {
  try {
    return localStorage.getItem(REMEMBER_PREF) !== '0';
  } catch {
    return true;
  }
}

export async function setRememberUnlock(remember: boolean): Promise<void> {
  try {
    localStorage.setItem(REMEMBER_PREF, remember ? '1' : '0');
  } catch {
    // Preference not saved; the default (on) applies.
  }
  if (!remember) await clearVaultKek();
}

export async function saveVaultKek(userId: string, kek: CryptoKey): Promise<void> {
  if (!available() || kek.extractable || !getRememberUnlock()) return;
  try {
    sessionStorage.setItem(SESSION_MARKER, '1');
    const now = Date.now();
    const record: StoredKek = { userId, kek, expiresAt: now + VAULT_IDLE_TIMEOUT_MS, hardExpiresAt: now + VAULT_MAX_LIFETIME_MS };
    await withStore('readwrite', (s) => s.put(record, RECORD_KEY));
  } catch {
    // Not persisted; the user will be asked for the password after a reload.
  }
}

/** Pushes the idle deadline forward while the user is active (never past the absolute lifetime). */
export async function touchVaultKek(userId: string): Promise<void> {
  if (!available()) return;
  try {
    const record = await readRecord();
    if (isUsable(record, userId)) {
      const expiresAt = Math.min(Date.now() + VAULT_IDLE_TIMEOUT_MS, record.hardExpiresAt);
      await withStore('readwrite', (s) => s.put({ ...record, expiresAt }, RECORD_KEY));
    }
  } catch {
    // Ignore; the record simply expires sooner.
  }
}

/**
 * Asks other open tabs of this origin whether one of them has the vault unlocked right now.
 * A tab opened alongside them may then reuse the stored key; after a browser restart there is
 * no such tab, so the key is deleted. Same-origin script is the only thing that can answer.
 */
async function aLiveTabVouches(userId: string): Promise<boolean> {
  if (typeof BroadcastChannel === 'undefined') return false;
  const channel = new BroadcastChannel(PEER_CHANNEL);
  try {
    return await new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), PEER_TIMEOUT_MS);
      channel.onmessage = (e: MessageEvent<{ type?: string }>) => {
        if (e.data?.type === 'unlocked') {
          clearTimeout(timer);
          resolve(true);
        }
      };
      channel.postMessage({ type: 'who-is-unlocked', userId });
    });
  } finally {
    channel.close();
  }
}

/**
 * Lets this tab vouch for the session while its vault is unlocked for the account being asked
 * about. Returns a stop function.
 */
export function answerSessionPeers(isUnlockedFor: (userId: string) => boolean): () => void {
  if (typeof BroadcastChannel === 'undefined') return () => {};
  const channel = new BroadcastChannel(PEER_CHANNEL);
  channel.onmessage = (e: MessageEvent<{ type?: string; userId?: unknown }>) => {
    if (e.data?.type === 'who-is-unlocked' && typeof e.data.userId === 'string' && isUnlockedFor(e.data.userId)) {
      channel.postMessage({ type: 'unlocked' });
    }
  };
  return () => channel.close();
}

export async function loadVaultKek(userId: string): Promise<CryptoKey | null> {
  if (!available()) return null;
  try {
    if (!getRememberUnlock()) {
      await clearVaultKek();
      return null;
    }
    const record = await readRecord();
    if (!isUsable(record, userId)) {
      if (record) await clearVaultKek();
      return null;
    }
    if (sessionStorage.getItem(SESSION_MARKER) !== '1') {
      // A tab without the marker: either a new tab beside open ones, or a fresh browser start.
      if (!(await aLiveTabVouches(userId))) {
        await clearVaultKek();
        return null;
      }
      sessionStorage.setItem(SESSION_MARKER, '1');
    }
    return record.kek;
  } catch {
    return null;
  }
}

export async function clearVaultKek(): Promise<void> {
  if (!available()) return;
  try {
    sessionStorage.removeItem(SESSION_MARKER);
    await withStore('readwrite', (s) => s.delete(RECORD_KEY));
  } catch {
    // Nothing stored, or storage unavailable.
  }
}

/** Deletes the stored key only if its idle deadline has passed (another tab may still be active). */
export async function clearVaultKekIfExpired(): Promise<void> {
  if (!available()) return;
  try {
    const record = await readRecord();
    if (record && (record.expiresAt <= Date.now() || !(record.hardExpiresAt > Date.now()))) await clearVaultKek();
  } catch {
    // Ignore; loadVaultKek re-checks the deadlines anyway.
  }
}
