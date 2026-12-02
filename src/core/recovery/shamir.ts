/**
 * Shamir's Secret Sharing over GF(2^8) (AES field, reduction polynomial x^8+x^4+x^3+x+1).
 *
 * Each byte of the secret is the constant term of an independent random polynomial of
 * degree (threshold - 1). Share x (1..255) holds the polynomial evaluations at x.
 * Any `threshold` shares reconstruct the secret by Lagrange interpolation at x = 0; fewer
 * reveal nothing about it (information-theoretic security), provided coefficients are
 * uniformly random, which is why they come from crypto.getRandomValues.
 */

const EXP = new Uint8Array(510);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    // multiply by generator 0x03
    x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x &= 0xff;
  }
  for (let i = 255; i < 510; i++) EXP[i] = EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function gfDiv(a: number, b: number): number {
  if (b === 0) throw new Error('Division by zero in GF(256)');
  if (a === 0) return 0;
  return EXP[(LOG[a] + 255 - LOG[b]) % 255];
}

export interface ShamirShare {
  /** Evaluation point, 1..255. */
  x: number;
  /** One byte per secret byte. */
  y: Uint8Array;
}

export function splitSecret(secret: Uint8Array, shareCount: number, threshold: number): ShamirShare[] {
  if (!Number.isInteger(threshold) || threshold < 2) throw new RangeError('Threshold must be at least 2.');
  if (!Number.isInteger(shareCount) || shareCount < threshold || shareCount > 255) {
    throw new RangeError('Share count must be between the threshold and 255.');
  }
  if (secret.length === 0) throw new RangeError('Secret must not be empty.');

  const shares: ShamirShare[] = Array.from({ length: shareCount }, (_, i) => ({
    x: i + 1,
    y: new Uint8Array(secret.length),
  }));
  const coeffs = new Uint8Array(threshold);
  for (let b = 0; b < secret.length; b++) {
    coeffs[0] = secret[b];
    crypto.getRandomValues(coeffs.subarray(1));
    for (const share of shares) {
      // Horner evaluation of the polynomial at share.x
      let acc = 0;
      for (let c = threshold - 1; c >= 0; c--) {
        acc = gfMul(acc, share.x) ^ coeffs[c];
      }
      share.y[b] = acc;
    }
  }
  coeffs.fill(0);
  return shares;
}

export function combineShares(shares: ShamirShare[]): Uint8Array {
  if (shares.length < 2) throw new RangeError('At least two shares are required.');
  const len = shares[0].y.length;
  const xs = new Set<number>();
  for (const s of shares) {
    if (!Number.isInteger(s.x) || s.x < 1 || s.x > 255) throw new RangeError('Invalid share index.');
    if (xs.has(s.x)) throw new RangeError('Duplicate share supplied.');
    if (s.y.length !== len) throw new RangeError('Shares have inconsistent lengths.');
    xs.add(s.x);
  }

  const secret = new Uint8Array(len);
  for (let b = 0; b < len; b++) {
    let acc = 0;
    for (let i = 0; i < shares.length; i++) {
      // Lagrange basis polynomial l_i(0) = prod_{j != i} x_j / (x_j - x_i); subtraction is XOR.
      let num = 1;
      let den = 1;
      for (let j = 0; j < shares.length; j++) {
        if (i === j) continue;
        num = gfMul(num, shares[j].x);
        den = gfMul(den, shares[j].x ^ shares[i].x);
      }
      acc ^= gfMul(shares[i].y[b], gfDiv(num, den));
    }
    secret[b] = acc;
  }
  return secret;
}
