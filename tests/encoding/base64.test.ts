import { describe, expect, it } from 'vitest';
import { base64ToBytes, bytesToBase64, bytesToBase64Url } from '../../src/core/encoding/base64';
import { base64UrlToBytes, bytesToBase64Url as keyUtilsBytesToBase64Url } from '../../src/core/crypto/keyUtils';

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) {
    crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  }
  return out;
}

describe('Stage 3: chunked base64 encoding', () => {
  it.each([0, 1, 2, 3, 4, 0x7fff, 0x8000, 0x8001, 0x10000 + 3, 200_001])(
    'matches Buffer base64 and round-trips for %i bytes',
    (n) => {
      const bytes = randomBytes(n);
      const b64 = bytesToBase64(bytes);
      expect(b64).toBe(Buffer.from(bytes).toString('base64'));
      expect(base64ToBytes(b64)).toEqual(bytes);
      expect(bytesToBase64Url(bytes)).toBe(Buffer.from(bytes).toString('base64url'));
    }
  );

  it('keyUtils Base64URL helpers stay compatible', () => {
    const bytes = randomBytes(1025);
    const url = keyUtilsBytesToBase64Url(bytes);
    expect(url).toBe(Buffer.from(bytes).toString('base64url'));
    expect(base64UrlToBytes(url)).toEqual(bytes);
  });

  it('encodes a 16 MiB .sbox-sized payload without stack overflow and in linear time', () => {
    const bytes = randomBytes(16 * 1024 * 1024);
    const start = performance.now();
    const b64 = bytesToBase64(bytes);
    const decoded = base64ToBytes(b64);
    const elapsed = performance.now() - start;

    expect(b64.length).toBe(Math.ceil(bytes.length / 3) * 4);
    expect(decoded.length).toBe(bytes.length);
    expect(decoded[bytes.length - 1]).toBe(bytes[bytes.length - 1]);
    // Generous bound: the old per-byte concatenation loop is several times slower at this size.
    expect(elapsed).toBeLessThan(5_000);
  });
});
