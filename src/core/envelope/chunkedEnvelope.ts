/**
 * SecureBox chunked envelope (v3) for large single files.
 *
 * v1 encrypts a whole file as one AES-GCM message, so the browser must hold the full
 * plaintext and ciphertext in memory. v3 splits the plaintext into fixed-size chunks,
 * each its own AES-256-GCM message, and reads/writes them through Blob slices so that
 * only one chunk is resident at a time.
 *
 * Binary layout:
 * +--------+--------+-----------------------------------------------------------+
 * | Offset | Length | Field                                                     |
 * +--------+--------+-----------------------------------------------------------+
 * | 0      | 4      | Magic "SBOX"                                              |
 * | 4      | 1      | Version 0x03                                              |
 * | 5      | 1      | Algorithm 0x01 (AES-256-GCM)                              |
 * | 6      | 1      | Nonce prefix length 0x08                                  |
 * | 7      | 8      | Random nonce prefix                                       |
 * | 15     | 4      | Chunk size (uint32 BE, plaintext bytes per full chunk)    |
 * | 19     | 2      | Metadata length M (uint16 BE)                             |
 * | 21     | M      | Metadata JSON (UTF-8)                                     |
 * | 21+M   | ...    | Chunks: ciphertext(len_i) || tag(16), back to back        |
 * +--------+--------+-----------------------------------------------------------+
 *
 * Chunk i (0-based) of N uses:
 *   nonce_i = prefix(8) || uint32_be(i)
 *   AAD_i   = header(0 .. 21+M) || uint32_be(i) || final_flag(1 byte: 1 if i == N-1)
 * Binding the whole header into every chunk authenticates the metadata and chunk size;
 * binding the index and final flag prevents chunk reordering, duplication, and truncation.
 * N = max(1, ceil(size / chunkSize)); a 0-byte file is one empty final chunk.
 */
import { SboxMetadata } from '../crypto/types';
import {
  EnvelopeTruncatedError,
  InvalidMagicBytesError,
  InvalidMetadataError,
  MetadataSizeMismatchError,
  UnsupportedAlgorithmError,
  UnsupportedVersionError,
} from './errors';
import { ALGO_AES_256_GCM, MAGIC_BYTES, MAX_METADATA_LENGTH_BYTES, TAG_LENGTH_BYTES } from './format';

export const FORMAT_VERSION_3 = 0x03;
export const CHUNK_NONCE_PREFIX_LENGTH = 8;
export const CHUNKED_HEADER_FIXED_LENGTH = 4 + 1 + 1 + 1 + CHUNK_NONCE_PREFIX_LENGTH + 4 + 2; // 21
export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
export const MIN_CHUNK_SIZE = 1024;
export const MAX_CHUNK_SIZE = 64 * 1024 * 1024;
/** Upper bound on plaintext size accepted by the chunked format (16 GiB). */
export const MAX_CHUNKED_PLAINTEXT_SIZE = 16 * 1024 * 1024 * 1024;
/** Files at or above this size are encrypted with v3 by the UI. */
export const CHUNKED_THRESHOLD_BYTES = 32 * 1024 * 1024;

export interface ChunkedEncryptResult {
  /** The .sbox v3 artifact as a Blob of chunk parts (never materialized as one buffer). */
  sboxBlob: Blob;
  key: CryptoKey;
  metadata: SboxMetadata;
}

export interface ChunkedDecryptResult {
  plaintextBlob: Blob;
  metadata: SboxMetadata;
}

export interface ChunkProgress {
  (doneBytes: number, totalBytes: number): void;
}

function chunkCountFor(size: number, chunkSize: number): number {
  return Math.max(1, Math.ceil(size / chunkSize));
}

function chunkNonce(prefix: Uint8Array, index: number): Uint8Array {
  const nonce = new Uint8Array(12);
  nonce.set(prefix, 0);
  new DataView(nonce.buffer).setUint32(8, index, false);
  return nonce;
}

function chunkAad(header: Uint8Array, index: number, isFinal: boolean): Uint8Array {
  const aad = new Uint8Array(header.length + 5);
  aad.set(header, 0);
  const dv = new DataView(aad.buffer);
  dv.setUint32(header.length, index, false);
  aad[header.length + 4] = isFinal ? 1 : 0;
  return aad;
}

async function readSlice(blob: Blob, start: number, end: number): Promise<Uint8Array> {
  return new Uint8Array(await blob.slice(start, end).arrayBuffer());
}

/**
 * Encrypts a file (or any Blob) into a chunked .sbox v3 envelope, one chunk in memory at a time.
 */
export async function encryptFileChunked(
  source: Blob,
  metadata: Omit<SboxMetadata, 'createdAt'>,
  options: { key?: CryptoKey; chunkSize?: number; onProgress?: ChunkProgress } = {}
): Promise<ChunkedEncryptResult> {
  const chunkSize = options.chunkSize ?? DEFAULT_CHUNK_SIZE;
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new RangeError(`Chunk size must be an integer between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE} bytes.`);
  }
  if (source.size > MAX_CHUNKED_PLAINTEXT_SIZE) {
    throw new RangeError('File exceeds the maximum size supported by chunked encryption.');
  }

  const key =
    options.key ??
    (await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']));

  const completeMetadata: SboxMetadata = {
    ...metadata,
    size: source.size,
    createdAt: Date.now(),
    custom: { ...(metadata.custom ?? {}), chunked: true },
  };
  const metadataBytes = new TextEncoder().encode(JSON.stringify(completeMetadata));
  if (metadataBytes.length > MAX_METADATA_LENGTH_BYTES) {
    throw new RangeError('Metadata exceeds the 4 KiB limit.');
  }

  const prefix = crypto.getRandomValues(new Uint8Array(CHUNK_NONCE_PREFIX_LENGTH));
  const header = new Uint8Array(CHUNKED_HEADER_FIXED_LENGTH + metadataBytes.length);
  header.set(MAGIC_BYTES, 0);
  header[4] = FORMAT_VERSION_3;
  header[5] = ALGO_AES_256_GCM;
  header[6] = CHUNK_NONCE_PREFIX_LENGTH;
  header.set(prefix, 7);
  const hv = new DataView(header.buffer);
  hv.setUint32(15, chunkSize, false);
  hv.setUint16(19, metadataBytes.length, false);
  header.set(metadataBytes, CHUNKED_HEADER_FIXED_LENGTH);

  const total = source.size;
  const count = chunkCountFor(total, chunkSize);
  const parts: BlobPart[] = [header as unknown as BlobPart];

  for (let i = 0; i < count; i++) {
    const start = i * chunkSize;
    const plain = await readSlice(source, start, Math.min(total, start + chunkSize));
    const ct = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: chunkNonce(prefix, i) as BufferSource,
        additionalData: chunkAad(header, i, i === count - 1) as BufferSource,
        tagLength: 128,
      },
      key,
      plain as BufferSource
    );
    parts.push(new Uint8Array(ct) as unknown as BlobPart);
    options.onProgress?.(Math.min(total, start + chunkSize), total);
  }

  return {
    sboxBlob: new Blob(parts, { type: 'application/octet-stream' }),
    key,
    metadata: completeMetadata,
  };
}

interface ParsedChunkedHeader {
  header: Uint8Array;
  prefix: Uint8Array;
  chunkSize: number;
  metadata: SboxMetadata;
}

async function parseChunkedHeader(source: Blob): Promise<ParsedChunkedHeader> {
  if (source.size < CHUNKED_HEADER_FIXED_LENGTH) {
    throw new EnvelopeTruncatedError('File is too small to contain a SecureBox v3 header');
  }
  const fixed = await readSlice(source, 0, CHUNKED_HEADER_FIXED_LENGTH);
  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (fixed[i] !== MAGIC_BYTES[i]) throw new InvalidMagicBytesError();
  }
  if (fixed[4] !== FORMAT_VERSION_3) throw new UnsupportedVersionError(fixed[4]);
  if (fixed[5] !== ALGO_AES_256_GCM) throw new UnsupportedAlgorithmError(fixed[5]);
  if (fixed[6] !== CHUNK_NONCE_PREFIX_LENGTH) {
    throw new EnvelopeTruncatedError('Invalid chunk nonce prefix length');
  }
  const dv = new DataView(fixed.buffer, fixed.byteOffset, fixed.byteLength);
  const chunkSize = dv.getUint32(15, false);
  const metaLen = dv.getUint16(19, false);
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new EnvelopeTruncatedError('Invalid chunk size in header');
  }
  if (metaLen === 0 || metaLen > MAX_METADATA_LENGTH_BYTES) {
    throw new InvalidMetadataError('Invalid metadata length in header');
  }
  const headerLen = CHUNKED_HEADER_FIXED_LENGTH + metaLen;
  if (source.size < headerLen + TAG_LENGTH_BYTES) {
    throw new EnvelopeTruncatedError('File is truncated before the first chunk');
  }
  const header = await readSlice(source, 0, headerLen);
  let metadata: SboxMetadata;
  try {
    metadata = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(header.subarray(CHUNKED_HEADER_FIXED_LENGTH)));
  } catch {
    throw new InvalidMetadataError('Metadata is not valid UTF-8 JSON');
  }
  if (!Number.isSafeInteger(metadata.size) || metadata.size < 0 || metadata.size > MAX_CHUNKED_PLAINTEXT_SIZE) {
    throw new MetadataSizeMismatchError(`Invalid size in metadata: ${metadata.size}`);
  }
  // NB: metadata is not yet authenticated here; every chunk's AAD covers it, so any tampering
  // fails the first chunk's tag check before plaintext is released.
  return { header, prefix: fixed.slice(7, 15), chunkSize, metadata };
}

/**
 * Decrypts a chunked .sbox v3 envelope, authenticating each chunk before accepting it.
 * The ciphertext length must exactly match the authenticated metadata size, so truncation
 * or appended bytes are rejected.
 */
export async function decryptFileChunked(
  source: Blob,
  key: CryptoKey,
  options: { onProgress?: ChunkProgress } = {}
): Promise<ChunkedDecryptResult> {
  const { header, prefix, chunkSize, metadata } = await parseChunkedHeader(source);
  const count = chunkCountFor(metadata.size, chunkSize);
  const expectedTotal = header.length + metadata.size + count * TAG_LENGTH_BYTES;
  if (source.size !== expectedTotal) {
    throw new MetadataSizeMismatchError(
      `Envelope length (${source.size} B) does not match authenticated size (expected ${expectedTotal} B)`
    );
  }

  const parts: BlobPart[] = [];
  let offset = header.length;
  for (let i = 0; i < count; i++) {
    const plainLen = i === count - 1 ? metadata.size - i * chunkSize : chunkSize;
    const ctLen = plainLen + TAG_LENGTH_BYTES;
    const ct = await readSlice(source, offset, offset + ctLen);
    offset += ctLen;
    let plain: ArrayBuffer;
    try {
      plain = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: chunkNonce(prefix, i) as BufferSource,
          additionalData: chunkAad(header, i, i === count - 1) as BufferSource,
          tagLength: 128,
        },
        key,
        ct as BufferSource
      );
    } catch {
      throw new Error(`Decryption failed at chunk ${i + 1} of ${count}: wrong key or tampered file.`);
    }
    parts.push(new Uint8Array(plain) as unknown as BlobPart);
    options.onProgress?.(Math.min(metadata.size, (i + 1) * chunkSize), metadata.size);
  }

  return {
    plaintextBlob: new Blob(parts, { type: metadata.mimeType || 'application/octet-stream' }),
    metadata,
  };
}

/** Reads the 5-byte prefix of an .sbox Blob and returns its format version. */
export async function detectBlobEnvelopeVersion(source: Blob): Promise<number> {
  if (source.size < 5) throw new EnvelopeTruncatedError('File is too small to read SecureBox header');
  const head = await readSlice(source, 0, 5);
  for (let i = 0; i < MAGIC_BYTES.length; i++) {
    if (head[i] !== MAGIC_BYTES[i]) throw new InvalidMagicBytesError();
  }
  return head[4];
}
