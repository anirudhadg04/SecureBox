/**
 * Account credentials, v2.
 *
 * Upgraded accounts (users.auth_kdf set) prove their password with an `authKey`: 32 bytes the
 * browser derives from the password with Argon2id + HKDF. The server stores a PBKDF2 hash of the
 * authKey and never sees the password, nor anything it could turn into the key that wraps the
 * vault. Accounts created before v2 (auth_kdf NULL) still send the raw password until their next
 * sign-in upgrades them; nothing else accepts a raw password.
 */
import crypto from 'crypto';
import { getDatabase } from './db.js';
import { isValidKekEnvelopePayload, verifyPassword } from './crypto.js';

export interface Argon2Params {
  algorithm: 'argon2id';
  version: 2;
  memoryKiB: number;
  iterations: number;
  parallelism: number;
  salt: string;
}

export interface VaultKeyWrap {
  kdf: Argon2Params;
  wrapped: string;
}

/** OWASP minimum for Argon2id. Clients may choose stronger, never weaker. */
const MIN = { memoryKiB: 19456, iterations: 2, parallelism: 1 };
/** Upper bounds, so a client can't make others (or itself) burn absurd memory/time. */
const MAX = { memoryKiB: 1048576, iterations: 20, parallelism: 8 };

/** What the server hands out for unknown identifiers; matches the client's default profile. */
export const DEFAULT_KDF_SHAPE = { memoryKiB: 65536, iterations: 3, parallelism: 1 };

export function parseArgon2Params(value: unknown): Argon2Params | null {
  if (!value || typeof value !== 'object') return null;
  const v = value as Record<string, unknown>;
  const int = (x: unknown, lo: number, hi: number) => Number.isInteger(x) && (x as number) >= lo && (x as number) <= hi;
  if (v.algorithm !== 'argon2id' || v.version !== 2) return null;
  if (!int(v.memoryKiB, MIN.memoryKiB, MAX.memoryKiB) || !int(v.iterations, MIN.iterations, MAX.iterations)) return null;
  if (!int(v.parallelism, MIN.parallelism, MAX.parallelism)) return null;
  if (typeof v.salt !== 'string' || !/^[A-Za-z0-9+/]{22}==$/.test(v.salt)) return null; // 16 bytes, base64
  return {
    algorithm: 'argon2id',
    version: 2,
    memoryKiB: v.memoryKiB as number,
    iterations: v.iterations as number,
    parallelism: v.parallelism as number,
    salt: v.salt,
  };
}

export function parseVaultKeyWrap(value: unknown): VaultKeyWrap | null {
  if (!value || typeof value !== 'object') return null;
  const v = value as Record<string, unknown>;
  const kdf = parseArgon2Params(v.kdf);
  if (!kdf || !isValidKekEnvelopePayload(v.wrapped)) return null;
  return { kdf, wrapped: v.wrapped };
}

export const isAuthKey = (x: unknown): x is string => typeof x === 'string' && /^[0-9a-f]{64}$/.test(x);

interface CredentialRow {
  password_hash: string;
  password_salt: string;
  auth_kdf: string | null;
}

/**
 * Checks `body.authKey` (upgraded accounts) or `body.password` (legacy accounts only). An upgraded
 * account never accepts a raw password, so a client can't be tricked into sending one.
 */
export async function verifyCredential(row: CredentialRow | undefined, body: unknown): Promise<boolean> {
  if (!row) return false;
  const b = (body ?? {}) as { authKey?: unknown; password?: unknown };
  if (row.auth_kdf) {
    return isAuthKey(b.authKey) && verifyPassword(b.authKey, row.password_salt, row.password_hash);
  }
  return typeof b.password === 'string' && b.password.length > 0 && verifyPassword(b.password, row.password_salt, row.password_hash);
}

export async function verifyUserCredential(userId: string, body: unknown): Promise<boolean> {
  const row = (await getDatabase().prepare(`SELECT password_hash, password_salt, auth_kdf FROM users WHERE id = ?`).get(userId)) as
    | CredentialRow
    | undefined;
  return verifyCredential(row, body);
}

export interface KeyParams {
  authKdf: Argon2Params | { algorithm: 'legacy' };
  vaultKeyWrap: VaultKeyWrap | null;
}

export function keyParamsFor(row: { auth_kdf: string | null; vault_key_wrap: string | null }): KeyParams {
  return {
    authKdf: row.auth_kdf ? (JSON.parse(row.auth_kdf) as Argon2Params) : { algorithm: 'legacy' },
    vaultKeyWrap: row.vault_key_wrap ? (JSON.parse(row.vault_key_wrap) as VaultKeyWrap) : null,
  };
}

export async function getKeyParams(userId: string): Promise<KeyParams> {
  const row = (await getDatabase().prepare(`SELECT auth_kdf, vault_key_wrap FROM users WHERE id = ?`).get(userId)) as
    | { auth_kdf: string | null; vault_key_wrap: string | null }
    | undefined;
  return keyParamsFor(row ?? { auth_kdf: null, vault_key_wrap: null });
}

/** A per-installation secret, created once and kept in the database. */
async function serverSecret(name: string): Promise<Buffer> {
  const db = getDatabase();
  const row = (await db.prepare(`SELECT value FROM server_secrets WHERE name = ?`).get(name)) as { value: string } | undefined;
  if (row) return Buffer.from(row.value, 'hex');
  const value = crypto.randomBytes(32).toString('hex');
  await db.prepare(`INSERT OR IGNORE INTO server_secrets (name, value) VALUES (?, ?)`).run(name, value);
  const stored = (await db.prepare(`SELECT value FROM server_secrets WHERE name = ?`).get(name)) as { value: string };
  return Buffer.from(stored.value, 'hex');
}

/**
 * Stable, plausible parameters for an identifier with no account, so pre-login does not reveal
 * which accounts exist: same shape as real ones, and the same salt every time it is asked.
 */
export async function decoyKdf(identifier: string): Promise<Argon2Params> {
  const salt = crypto.createHmac('sha256', await serverSecret('prelogin-decoy')).update(identifier).digest().subarray(0, 16);
  return { algorithm: 'argon2id', version: 2, ...DEFAULT_KDF_SHAPE, salt: salt.toString('base64') };
}
