import { describe, expect, it } from 'vitest';
import {
  CHUNKED_HEADER_FIXED_LENGTH,
  decryptFileChunked,
  encryptFileChunked,
  detectBlobEnvelopeVersion,
} from '../../src/core/envelope/chunkedEnvelope';
import { decryptAnyBlob, encryptDocument } from '../../src/core/crypto/service';

const CHUNK = 1024;
const TAG = 16;

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

async function bytesOf(blob: Blob): Promise<Uint8Array> {
  return new Uint8Array(await blob.arrayBuffer());
}

async function encrypt(data: Uint8Array, chunkSize = CHUNK) {
  return encryptFileChunked(new Blob([data as BlobPart]), { originalName: 'big.bin', mimeType: 'application/octet-stream', size: data.length }, { chunkSize });
}

function headerLength(sbox: Uint8Array): number {
  return CHUNKED_HEADER_FIXED_LENGTH + new DataView(sbox.buffer, sbox.byteOffset).getUint16(19, false);
}

describe('Stage 4: chunked .sbox v3 envelope', () => {
  it.each([0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 512])('round-trips %i bytes', async (n) => {
    const data = randomBytes(n);
    const { sboxBlob, key, metadata } = await encrypt(data);
    expect(metadata.size).toBe(n);
    const expectedChunks = Math.max(1, Math.ceil(n / CHUNK));
    const sbox = await bytesOf(sboxBlob);
    expect(sbox.length).toBe(headerLength(sbox) + n + expectedChunks * TAG);

    const { plaintextBlob, metadata: m2 } = await decryptFileChunked(sboxBlob, key);
    expect(await bytesOf(plaintextBlob)).toEqual(data);
    expect(m2).toEqual(metadata);
  });

  it('is detected as version 3 and routed by decryptAnyBlob; v1 still decrypts through the same router', async () => {
    const data = randomBytes(5000);
    const v3 = await encrypt(data);
    expect(await detectBlobEnvelopeVersion(v3.sboxBlob)).toBe(3);
    const r3 = await decryptAnyBlob(v3.sboxBlob, v3.key);
    expect(r3.type).toBe('single');
    expect(await bytesOf(r3.downloadBlob)).toEqual(data);
    expect(r3.downloadFilename).toBe('big.bin');

    const v1 = await encryptDocument(data, { originalName: 'small.bin', mimeType: 'application/octet-stream', size: data.length });
    const r1 = await decryptAnyBlob(new Blob([v1.sboxBytes as BlobPart]), v1.key);
    expect(await bytesOf(r1.downloadBlob)).toEqual(data);
  });

  describe('rejects tampering', () => {
    const data = randomBytes(4 * CHUNK);

    async function expectReject(mutate: (sbox: Uint8Array, hdr: number) => Uint8Array) {
      const { sboxBlob, key } = await encrypt(data);
      const sbox = await bytesOf(sboxBlob);
      const mutated = mutate(sbox.slice(), headerLength(sbox));
      await expect(decryptFileChunked(new Blob([mutated as BlobPart]), key)).rejects.toThrow();
    }

    const chunkAt = (hdr: number, i: number) => hdr + i * (CHUNK + TAG);

    it('a flipped ciphertext bit in a middle chunk', () =>
      expectReject((s, hdr) => {
        s[chunkAt(hdr, 2) + 7] ^= 1;
        return s;
      }));

    it('a modified metadata byte (header is bound into every chunk)', () =>
      expectReject((s) => {
        s[CHUNKED_HEADER_FIXED_LENGTH + 3] ^= 1;
        return s;
      }));

    it('swapped chunks (index is bound into each chunk)', () =>
      expectReject((s, hdr) => {
        const a = s.slice(chunkAt(hdr, 1), chunkAt(hdr, 2));
        const b = s.slice(chunkAt(hdr, 2), chunkAt(hdr, 3));
        s.set(b, chunkAt(hdr, 1));
        s.set(a, chunkAt(hdr, 2));
        return s;
      }));

    it('a dropped final chunk (truncation)', () => expectReject((s, hdr) => s.slice(0, chunkAt(hdr, 3))));

    it('appended trailing bytes', () =>
      expectReject((s) => {
        const out = new Uint8Array(s.length + 16);
        out.set(s);
        return out;
      }));

    it('a forged smaller size in metadata that makes a middle chunk look final', async () => {
      // Even if an attacker rewrote metadata.size to end at chunk 2, the header change alone
      // invalidates every chunk's AAD; this asserts that end-to-end.
      const { sboxBlob, key } = await encrypt(data);
      const sbox = await bytesOf(sboxBlob);
      const hdr = headerLength(sbox);
      const meta = JSON.parse(new TextDecoder().decode(sbox.subarray(CHUNKED_HEADER_FIXED_LENGTH, hdr)));
      meta.size = 2 * CHUNK;
      const metaBytes = new TextEncoder().encode(JSON.stringify(meta));
      const forgedHeader = new Uint8Array(CHUNKED_HEADER_FIXED_LENGTH + metaBytes.length);
      forgedHeader.set(sbox.subarray(0, CHUNKED_HEADER_FIXED_LENGTH));
      new DataView(forgedHeader.buffer).setUint16(19, metaBytes.length, false);
      forgedHeader.set(metaBytes, CHUNKED_HEADER_FIXED_LENGTH);
      const forged = new Blob([forgedHeader as BlobPart, sbox.subarray(hdr, hdr + 2 * (CHUNK + TAG)) as BlobPart]);
      await expect(decryptFileChunked(forged, key)).rejects.toThrow(/chunk 1 of 2/);
    });
  });

  it('rejects the wrong key', async () => {
    const { sboxBlob } = await encrypt(randomBytes(3000));
    const other = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    await expect(decryptFileChunked(sboxBlob, other)).rejects.toThrow(/wrong key or tampered/);
  });

  it('handles a 60 MiB file (beyond the old 50 MB JSON upload cap) with the default 4 MiB chunks', async () => {
    const data = randomBytes(60 * 1024 * 1024);
    const { sboxBlob, key } = await encryptFileChunked(new Blob([data as BlobPart]), {
      originalName: 'video.mp4',
      mimeType: 'video/mp4',
      size: data.length,
    });
    const { plaintextBlob } = await decryptFileChunked(sboxBlob, key);
    expect(plaintextBlob.size).toBe(data.length);
    const out = await bytesOf(plaintextBlob);
    // Spot-check across chunk boundaries rather than comparing 60 MiB element-wise.
    for (const i of [0, 4 * 1024 * 1024 - 1, 4 * 1024 * 1024, 31_457_280, data.length - 1]) expect(out[i]).toBe(data[i]);
    const [a, b] = await Promise.all([crypto.subtle.digest('SHA-256', data as BufferSource), crypto.subtle.digest('SHA-256', out as BufferSource)]);
    expect(new Uint8Array(b)).toEqual(new Uint8Array(a));
  }, 60_000);
});
