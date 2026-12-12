/**
 * Password -> keys, v2.
 *
 *   password --Argon2id(random per-user salt)--> root
 *       root --HKDF "auth"-->  authKey      sent to the server (which hashes it again); proves the password
 *       root --HKDF "vault"--> passwordKey  never leaves the browser; wraps the vault key
 *   vault key: random 256-bit; wraps document keys and the sharing private key
 *
 * The server never receives the password or anything it can turn into passwordKey, and guessing
 * a password offline costs one memory-hard Argon2id evaluation per guess.
 */
import { argon2id } from 'hash-wasm';
import { base64ToBytes, bytesToBase64 } from '../encoding/base64';
import { openEnvelope, sealEnvelope } from './sharingKeyUtils';

export interface Argon2Params {
  algorithm: 'argon2id';
  version: 2;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  /** base64, 16 random bytes */
  salt: string;
}

/** `legacy`: an account that still signs in with the raw password (upgraded at its next sign-in). */
export type AuthKdf = Argon2Params | { algorithm: 'legacy' };

/** The vault key sealed under a passwordKey, with the parameters that passwordKey was derived with. */
export interface VaultKeyWrap {
  kdf: Argon2Params;
  wrapped: string;
}

/** OWASP's minimum Argon2id profile; the server refuses anything weaker. */
export const MIN_ARGON2 = { memoryKiB: 19456, iterations: 2, parallelism: 1 } as const;

/**
 * Parameters for new keys. ~0.3 s in a modern browser. Tests lower this to MIN_ARGON2; the
 * server enforces the minimum regardless of what a client sends.
 */
export const kdfConfig: { memoryKiB: number; iterations: number; parallelism: number } = {
  memoryKiB: 65536,
  iterations: 3,
  parallelism: 1,
};

export const isArgon2 = (kdf: AuthKdf | null | undefined): kdf is Argon2Params => kdf?.algorithm === 'argon2id';

export function newArgon2Params(): Argon2Params {
  return {
    algorithm: 'argon2id',
    version: 2,
    memoryKiB: kdfConfig.memoryKiB,
    iterations: kdfConfig.iterations,
    parallelism: kdfConfig.parallelism,
    salt: bytesToBase64(crypto.getRandomValues(new Uint8Array(16))),
  };
}

export const sameKdf = (a: Argon2Params, b: Argon2Params): boolean =>
  a.salt === b.salt && a.memoryKiB === b.memoryKiB && a.iterations === b.iterations && a.parallelism === b.parallelism;

export interface PasswordKeys {
  /** 64 hex chars. Sent to the server instead of the password. */
  authKey: string;
  /** Non-extractable AES-GCM key that wraps the vault key. */
  passwordKey: CryptoKey;
  kdf: Argon2Params;
}

const enc = new TextEncoder();
const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

type Argon2Input = { password: string; salt: Uint8Array; parallelism: number; iterations: number; memorySize: number };

/** One shared worker, created on first use (or by prewarmArgon2). null: workers unavailable/broken. */
let worker: Worker | null | undefined;
let nextId = 0;
const pending = new Map<number, { resolve: (root: Uint8Array) => void; reject: (err: Error) => void }>();

function getWorker(): Worker | null {
  if (worker !== undefined) return worker;
  if (typeof Worker === 'undefined') return (worker = null);
  try {
    worker = new Worker(new URL('./argon2.worker.ts', import.meta.url), { type: 'module' });
  } catch {
    return (worker = null);
  }
  worker.onmessage = (e: MessageEvent<{ id: number; root?: Uint8Array; error?: string }>) => {
    const job = pending.get(e.data.id);
    if (!job) return;
    pending.delete(e.data.id);
    if (e.data.root) job.resolve(e.data.root);
    else job.reject(new Error(e.data.error || 'Argon2 failed'));
  };
  worker.onerror = () => {
    // The worker could not load (blocked script, old browser): finish its jobs on the main thread.
    worker?.terminate();
    worker = null;
    for (const [id, job] of pending) {
      pending.delete(id);
      job.reject(new WorkerUnavailable());
    }
  };
  return worker;
}

class WorkerUnavailable extends Error {}

/** Starts the Argon2 worker ahead of time (e.g. when the sign-up form opens), so it is ready on submit. */
export function prewarmArgon2(): void {
  getWorker();
}

/** Argon2id in a Web Worker, keeping the page responsive; on the main thread if no worker can run. */
async function runArgon2(input: Argon2Input): Promise<Uint8Array> {
  const w = getWorker();
  if (w) {
    try {
      return await new Promise<Uint8Array>((resolve, reject) => {
        const id = ++nextId;
        pending.set(id, { resolve, reject });
        w.postMessage({ id, ...input });
      });
    } catch (err) {
      if (!(err instanceof WorkerUnavailable)) throw err;
    }
  }
  return argon2id({ ...input, hashLength: 32, outputType: 'binary' });
}

export async function derivePasswordKeys(password: string, kdf: Argon2Params): Promise<PasswordKeys> {
  if (!password) throw new Error('Password required.');
  const root = await runArgon2({
    password: password.normalize('NFC'),
    salt: base64ToBytes(kdf.salt),
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memoryKiB,
  });
  try {
    const base = await crypto.subtle.importKey('raw', root as BufferSource, 'HKDF', false, ['deriveBits', 'deriveKey']);
    const hkdf = (info: string) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(info) });
    const authBits = new Uint8Array(await crypto.subtle.deriveBits(hkdf('SecureBox:auth:v2'), base, 256));
    const passwordKey = await crypto.subtle.deriveKey(hkdf('SecureBox:vault-wrap:v2'), base, { name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
    const authKey = toHex(authBits);
    authBits.fill(0);
    return { authKey, passwordKey, kdf };
  } finally {
    root.fill(0);
  }
}

export function generateVaultKeyBytes(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

// Bound to the derivation parameters, so a wrap can't be replayed against other parameters.
const wrapAad = (kdf: Argon2Params) => `SecureBox:vault-key:v2:${kdf.salt}:${kdf.memoryKiB}:${kdf.iterations}:${kdf.parallelism}`;

export async function wrapVaultKey(vaultKeyBytes: Uint8Array, keys: PasswordKeys): Promise<VaultKeyWrap> {
  if (vaultKeyBytes.length !== 32) throw new Error('Vault key must be 32 bytes.');
  return { kdf: keys.kdf, wrapped: await sealEnvelope(vaultKeyBytes, keys.passwordKey, wrapAad(keys.kdf)) };
}

/** Throws if `keys` were not derived from the password (and parameters) this wrap was made with. */
export async function unwrapVaultKey(wrap: VaultKeyWrap, keys: PasswordKeys): Promise<Uint8Array> {
  const bytes = await openEnvelope(wrap.wrapped, keys.passwordKey, wrapAad(wrap.kdf));
  if (bytes.length !== 32) throw new Error('Malformed vault key.');
  return bytes;
}
