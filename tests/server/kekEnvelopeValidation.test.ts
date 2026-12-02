import { describe, expect, it } from 'vitest';
import { isValidKekEnvelopePayload } from '../../server/crypto';

const b64 = (len: number, fill = 7) => Buffer.alloc(len, fill).toString('base64');
const envelope = (iv: string, ct: string) => JSON.stringify({ v: 1, alg: 'AES-256-GCM', iv, ct });

describe('isValidKekEnvelopePayload strict base64', () => {
  it('accepts a canonical envelope', () => {
    expect(isValidKekEnvelopePayload(envelope(b64(12), b64(48)))).toBe(true);
  });

  it('rejects base64 fields containing non-alphabet characters that Buffer.from would skip', () => {
    const iv = b64(12);
    // Injected junk decodes to the same 12 bytes under lenient Buffer.from parsing
    expect(isValidKekEnvelopePayload(envelope(`${iv.slice(0, 8)}!!${iv.slice(8)}`, b64(48)))).toBe(false);
    expect(isValidKekEnvelopePayload(envelope(iv, `${b64(48)} `))).toBe(false);
    expect(isValidKekEnvelopePayload(envelope(iv, `-${b64(48).slice(1)}`))).toBe(false);
  });

  it('rejects unpadded or URL-safe base64', () => {
    expect(isValidKekEnvelopePayload(envelope(b64(12), b64(49).replace(/=+$/, '')))).toBe(false);
    expect(isValidKekEnvelopePayload(envelope(b64(12, 0xfb), b64(48, 0xff).replace(/\//g, '_')))).toBe(false);
  });

  it('rejects wrong lengths', () => {
    expect(isValidKekEnvelopePayload(envelope(b64(16), b64(48)))).toBe(false);
    expect(isValidKekEnvelopePayload(envelope(b64(12), b64(8)))).toBe(false);
  });
});
