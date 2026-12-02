import crypto from 'crypto';

const PBKDF2_ITERATIONS = 600000;
const PBKDF2_KEY_LEN = 64;
const PBKDF2_DIGEST = 'sha512';

/**
 * Hashes a password with a fresh cryptographically random 32-byte salt using PBKDF2-SHA512
 * configured with 600,000 iterations (OWASP recommendation for password storage).
 */
export async function hashPassword(password: string): Promise<{ hash: string; salt: string }> {
  return new Promise((resolve, reject) => {
    const saltBytes = crypto.randomBytes(32);
    const salt = saltBytes.toString('hex');

    crypto.pbkdf2(password, salt, PBKDF2_ITERATIONS, PBKDF2_KEY_LEN, PBKDF2_DIGEST, (err, derivedKey) => {
      if (err) return reject(err);
      resolve({
        hash: derivedKey.toString('hex'),
        salt,
      });
    });
  });
}

/**
 * Verifies a supplied password against a known salt and hash using timing-safe comparison.
 */
export async function verifyPassword(password: string, salt: string, expectedHash: string): Promise<boolean> {
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, PBKDF2_ITERATIONS, PBKDF2_KEY_LEN, PBKDF2_DIGEST, (err, derivedKey) => {
      if (err) return reject(err);
      const computedBuffer = Buffer.from(derivedKey.toString('hex'), 'hex');
      const expectedBuffer = Buffer.from(expectedHash, 'hex');

      if (computedBuffer.length !== expectedBuffer.length) {
        return resolve(false);
      }
      resolve(crypto.timingSafeEqual(computedBuffer, expectedBuffer));
    });
  });
}

/**
 * Computes a SHA-256 hash of a session token for storage in the database.
 */
export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

/**
 * Generates a 256-bit cryptographically secure random session token.
 */
export function generateSecureToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Generates a random UUID v4.
 */
export function generateUuid(): string {
  return crypto.randomUUID();
}

/**
 * Validates that a client-submitted key payload conforms to the Stage-1
 * AES-256-GCM KEK envelope structure: { v: 1, alg: 'AES-256-GCM', iv: 12B b64, ct: >=16B b64 }.
 */
export function isValidKekEnvelopePayload(payload: unknown): payload is string {
  if (typeof payload !== 'string' || payload.length > 16384) {
    return false;
  }
  try {
    const parsed = JSON.parse(payload);
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      parsed.v !== 1 ||
      parsed.alg !== 'AES-256-GCM' ||
      typeof parsed.iv !== 'string' ||
      typeof parsed.ct !== 'string'
    ) {
      return false;
    }
    // Buffer.from silently skips non-base64 characters, so enforce canonical base64 first.
    const strictB64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
    if (!strictB64.test(parsed.iv) || !strictB64.test(parsed.ct)) {
      return false;
    }
    const ivBuf = Buffer.from(parsed.iv, 'base64');
    const ctBuf = Buffer.from(parsed.ct, 'base64');
    return ivBuf.length === 12 && ctBuf.length >= 16;
  } catch {
    return false;
  }
}
