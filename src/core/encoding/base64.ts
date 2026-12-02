/**
 * Linear-time Base64 helpers for large binary payloads (multi-megabyte .sbox files).
 *
 * The naive `binary += String.fromCharCode(bytes[i])` loop creates one string
 * operation per byte, and `String.fromCharCode(...bytes)` on a whole buffer blows the
 * call stack past ~100k arguments. Here bytes are converted in bounded chunks whose
 * strings are joined once, keeping both stack depth and string churn bounded.
 */

// 32 KiB per fromCharCode call stays well under every engine's argument limit.
const CHUNK_SIZE = 0x8000;

export function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.length <= CHUNK_SIZE) {
    return btoa(String.fromCharCode.apply(null, bytes as unknown as number[]));
  }
  const parts: string[] = new Array(Math.ceil(bytes.length / CHUNK_SIZE));
  for (let i = 0, p = 0; i < bytes.length; i += CHUNK_SIZE, p++) {
    parts[p] = String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK_SIZE) as unknown as number[]);
  }
  return btoa(parts.join(''));
}

export function base64ToBytes(base64: string): Uint8Array {
  const binary = atob(base64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
