/**
 * Offline recovery kit for the client-side vault KEK.
 *
 * A random 160-bit recovery secret R is generated in the browser. The server stores only
 *   wrapped_kek = AES-256-GCM_{HKDF(R, userId)}(KEK_bytes)   with AAD "SecureBox:RecoveryKek:v1:<userId>"
 * so neither R nor the KEK ever leaves the client. R is shown to the user once, either as a
 * single recovery code or split with Shamir's Secret Sharing into N shares of which any M
 * reconstruct it. If the account password is later reset, R unwraps the old KEK so the client
 * can re-wrap every stored key under the KEK derived from the new password.
 *
 * Text formats (Crockford Base32, grouped in 4s, case-insensitive, I/L→1, O→0 on input):
 *   Code:  SBRC-XXXX-XXXX-...       payload = R(20) || SHA-256(R)[0..2)
 *   Share: SBRS-<M>-<x>-<tag>-XXXX-...  payload = y(20) || SHA-256(M||x||tag||y)[0..2)
 *          tag = hex(SHA-256(R)[0..2)) identifies which kit a share belongs to.
 */
import { combineShares, splitSecret } from './shamir';
import { openEnvelope, sealEnvelope } from '../crypto/sharingKeyUtils';

export const RECOVERY_SECRET_LENGTH = 20;
const CHECKSUM_LENGTH = 2;
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export class RecoveryFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RecoveryFormatError';
  }
}

function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function base32Decode(text: string, byteLength: number): Uint8Array {
  const clean = text.toUpperCase().replace(/[\s-]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
  const out = new Uint8Array(byteLength);
  let bits = 0;
  let value = 0;
  let idx = 0;
  for (const ch of clean) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new RecoveryFormatError(`Invalid character "${ch}" in recovery text.`);
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      if (idx >= byteLength) throw new RecoveryFormatError('Recovery text is too long.');
      out[idx++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  if (idx !== byteLength) throw new RecoveryFormatError('Recovery text is too short.');
  return out;
}

const group = (s: string) => s.match(/.{1,4}/g)!.join('-');

async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const buf = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    buf.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
}

const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export function generateRecoverySecret(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(RECOVERY_SECRET_LENGTH));
}

async function kitTag(secret: Uint8Array): Promise<string> {
  return toHex((await sha256(secret)).subarray(0, 2));
}

export async function formatRecoveryCode(secret: Uint8Array): Promise<string> {
  const check = (await sha256(secret)).subarray(0, CHECKSUM_LENGTH);
  const payload = new Uint8Array(RECOVERY_SECRET_LENGTH + CHECKSUM_LENGTH);
  payload.set(secret, 0);
  payload.set(check, RECOVERY_SECRET_LENGTH);
  return `SBRC-${group(base32Encode(payload))}`;
}

export async function parseRecoveryCode(code: string): Promise<Uint8Array> {
  // Users copy codes with stray spaces or line breaks; whitespace carries no information.
  const trimmed = code.replace(/\s+/g, '').toUpperCase();
  if (!trimmed.startsWith('SBRC-')) throw new RecoveryFormatError('Recovery code must start with "SBRC-".');
  const payload = base32Decode(trimmed.slice(5), RECOVERY_SECRET_LENGTH + CHECKSUM_LENGTH);
  const secret = payload.slice(0, RECOVERY_SECRET_LENGTH);
  const expected = (await sha256(secret)).subarray(0, CHECKSUM_LENGTH);
  if (expected[0] !== payload[RECOVERY_SECRET_LENGTH] || expected[1] !== payload[RECOVERY_SECRET_LENGTH + 1]) {
    throw new RecoveryFormatError('Recovery code checksum mismatch — check for typos.');
  }
  return secret;
}

export async function splitRecoverySecret(secret: Uint8Array, shareCount: number, threshold: number): Promise<string[]> {
  const tag = await kitTag(secret);
  const tagBytes = new TextEncoder().encode(tag);
  const shares = splitSecret(secret, shareCount, threshold);
  return Promise.all(
    shares.map(async ({ x, y }) => {
      const check = (await sha256(Uint8Array.of(threshold, x), tagBytes, y)).subarray(0, CHECKSUM_LENGTH);
      const payload = new Uint8Array(RECOVERY_SECRET_LENGTH + CHECKSUM_LENGTH);
      payload.set(y, 0);
      payload.set(check, RECOVERY_SECRET_LENGTH);
      return `SBRS-${threshold}-${x}-${tag.toUpperCase()}-${group(base32Encode(payload))}`;
    })
  );
}

interface ParsedShare {
  threshold: number;
  x: number;
  tag: string;
  y: Uint8Array;
}

export async function parseRecoveryShare(text: string): Promise<ParsedShare> {
  const m = /^SBRS-(\d{1,3})-(\d{1,3})-([0-9A-F]{4})-([0-9A-Z-]+)$/i.exec(text.trim().replace(/\s+/g, ''));
  if (!m) throw new RecoveryFormatError('Recovery share must look like "SBRS-<M>-<n>-<tag>-XXXX-...".');
  const threshold = Number(m[1]);
  const x = Number(m[2]);
  const tag = m[3].toLowerCase();
  if (threshold < 2 || threshold > 255 || x < 1 || x > 255) throw new RecoveryFormatError('Recovery share header is invalid.');
  const payload = base32Decode(m[4], RECOVERY_SECRET_LENGTH + CHECKSUM_LENGTH);
  const y = payload.slice(0, RECOVERY_SECRET_LENGTH);
  const expected = (await sha256(Uint8Array.of(threshold, x), new TextEncoder().encode(tag), y)).subarray(0, CHECKSUM_LENGTH);
  if (expected[0] !== payload[RECOVERY_SECRET_LENGTH] || expected[1] !== payload[RECOVERY_SECRET_LENGTH + 1]) {
    throw new RecoveryFormatError(`Recovery share #${x} checksum mismatch — check for typos.`);
  }
  return { threshold, x, tag, y };
}

export async function combineRecoveryShares(texts: string[]): Promise<Uint8Array> {
  const parsed = await Promise.all(texts.filter((t) => t.trim()).map(parseRecoveryShare));
  if (parsed.length === 0) throw new RecoveryFormatError('Enter your recovery shares.');
  const { threshold, tag } = parsed[0];
  if (parsed.some((p) => p.tag !== tag || p.threshold !== threshold)) {
    throw new RecoveryFormatError('These shares come from different recovery kits.');
  }
  const unique = [...new Map(parsed.map((p) => [p.x, p])).values()];
  if (unique.length < threshold) {
    throw new RecoveryFormatError(`This kit needs ${threshold} distinct shares; ${unique.length} provided.`);
  }
  const secret = combineShares(unique.slice(0, threshold).map(({ x, y }) => ({ x, y })));
  if ((await kitTag(secret)) !== tag) {
    throw new RecoveryFormatError('Shares did not reconstruct a valid recovery secret.');
  }
  return secret;
}

async function deriveRecoveryKey(secret: Uint8Array, userId: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey('raw', secret as BufferSource, { name: 'HKDF' }, false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('SecureBox:Recovery:v1'),
      info: new TextEncoder().encode(userId),
    },
    ikm,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

const recoveryAad = (userId: string) => `SecureBox:RecoveryKek:v1:${userId}`;

/** Seals the raw vault KEK under the recovery secret. The result is safe to store server-side. */
export async function sealKekForRecovery(kekBytes: Uint8Array, secret: Uint8Array, userId: string): Promise<string> {
  if (kekBytes.length !== 32) throw new Error('Vault KEK must be 32 bytes.');
  return sealEnvelope(kekBytes, await deriveRecoveryKey(secret, userId), recoveryAad(userId));
}

/** Recovers the raw vault KEK. Throws if the secret is wrong for this kit. */
export async function openKekWithRecovery(wrappedKek: string, secret: Uint8Array, userId: string): Promise<Uint8Array> {
  try {
    return await openEnvelope(wrappedKek, await deriveRecoveryKey(secret, userId), recoveryAad(userId));
  } catch {
    throw new Error('Recovery code or shares do not match this account’s recovery kit.');
  }
}
