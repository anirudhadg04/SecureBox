/**
 * Keeps the unlocked vault KEK across page reloads for the current browser session only.
 *
 * The key is a non-extractable CryptoKey stored in IndexedDB, so page script can use it but
 * never read its bytes. A sessionStorage marker ties it to this browser session: when the
 * browser is closed the marker is gone and the stored key is wiped on the next load. Records
 * also carry an idle deadline, and logout or "Lock" clears them.
 *
 * Every function fails closed and quietly: without IndexedDB (or in private modes that block
 * it) the vault simply asks for the password again after a reload.
 */

const DB_NAME = 'securebox-session';
const STORE = 'vault';
const RECORD_KEY = 'kek';
const SESSION_MARKER = 'securebox:vault-session';

export const VAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;

interface StoredKek {
  userId: string;
  kek: CryptoKey;
  expiresAt: number;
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

export async function saveVaultKek(userId: string, kek: CryptoKey): Promise<void> {
  if (!available() || kek.extractable) return;
  try {
    sessionStorage.setItem(SESSION_MARKER, '1');
    const record: StoredKek = { userId, kek, expiresAt: Date.now() + VAULT_IDLE_TIMEOUT_MS };
    await withStore('readwrite', (s) => s.put(record, RECORD_KEY));
  } catch {
    // Not persisted; the user will be asked for the password after a reload.
  }
}

/** Pushes the idle deadline forward while the user is active. */
export async function touchVaultKek(userId: string): Promise<void> {
  if (!available()) return;
  try {
    const record = await withStore<StoredKek | undefined>('readonly', (s) => s.get(RECORD_KEY));
    if (record && record.userId === userId) {
      await withStore('readwrite', (s) => s.put({ ...record, expiresAt: Date.now() + VAULT_IDLE_TIMEOUT_MS }, RECORD_KEY));
    }
  } catch {
    // Ignore; the record simply expires sooner.
  }
}

export async function loadVaultKek(userId: string): Promise<CryptoKey | null> {
  if (!available()) return null;
  try {
    if (sessionStorage.getItem(SESSION_MARKER) !== '1') {
      // New browser session: never reuse a key left over from a previous one.
      await clearVaultKek();
      return null;
    }
    const record = await withStore<StoredKek | undefined>('readonly', (s) => s.get(RECORD_KEY));
    if (!record || record.userId !== userId || record.expiresAt <= Date.now() || !(record.kek instanceof CryptoKey)) {
      await clearVaultKek();
      return null;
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
