import crypto from 'crypto';
import fs from 'fs';
import type { Db } from './db.js';
import { resolveStoragePath } from './storage.js';

/**
 * Encrypted .sbox bytes are stored in the database as fixed-size chunks, so the server needs no
 * persistent disk (serverless hosts have none) and every request body stays under the ~4.5 MB
 * limit of serverless platforms. Every chunk but the last is exactly CHUNK_SIZE bytes.
 *
 * Documents written before this change keep their file on disk (storage_path is a file path);
 * they are read from there, sliced into the same chunk layout.
 */
export const CHUNK_SIZE = 2 * 1024 * 1024;

/** storage_path value for documents whose bytes live in document_chunks. */
export const DB_STORAGE = 'db:';

export interface StoredDoc {
  id: string;
  storage_path: string;
  ciphertext_size: number;
}

export function chunkCount(size: number): number {
  return Math.max(1, Math.ceil(size / CHUNK_SIZE));
}

export async function putChunk(db: Db, documentId: string, seq: number, data: Uint8Array): Promise<void> {
  await db.prepare(`INSERT OR REPLACE INTO document_chunks (document_id, seq, data) VALUES (?, ?, ?)`).run(documentId, seq, data);
}

export async function deleteChunks(db: Db, documentId: string): Promise<void> {
  await db.prepare(`DELETE FROM document_chunks WHERE document_id = ?`).run(documentId);
}

/** Removes a document's stored bytes, wherever they live. Never throws for a missing file. */
export async function deleteStoredBytes(db: Db, doc: { id: string; storage_path: string }): Promise<void> {
  if (doc.storage_path === DB_STORAGE) {
    await deleteChunks(db, doc.id);
    return;
  }
  try {
    await fs.promises.unlink(resolveStoragePath(doc.storage_path));
  } catch {
    // Already gone.
  }
}

/** One chunk of a stored document, or null if it does not exist. */
export async function readChunk(db: Db, doc: StoredDoc, seq: number): Promise<Buffer | null> {
  if (!Number.isSafeInteger(seq) || seq < 0 || seq >= chunkCount(doc.ciphertext_size)) return null;
  if (doc.storage_path === DB_STORAGE) {
    const row = (await db.prepare(`SELECT data FROM document_chunks WHERE document_id = ? AND seq = ?`).get(doc.id, seq)) as { data: Buffer } | undefined;
    return row ? row.data : null;
  }
  // Legacy on-disk document.
  const file = resolveStoragePath(doc.storage_path);
  let handle: fs.promises.FileHandle | null = null;
  try {
    handle = await fs.promises.open(file, 'r');
    const start = seq * CHUNK_SIZE;
    const length = Math.max(0, Math.min(CHUNK_SIZE, doc.ciphertext_size - start));
    const buf = Buffer.alloc(length);
    const { bytesRead } = await handle.read(buf, 0, length, start);
    return buf.subarray(0, bytesRead);
  } catch {
    return null;
  } finally {
    await handle?.close();
  }
}

/** SHA-256 (hex) of a document's stored chunks, read back in order. */
export async function hashStoredChunks(db: Db, documentId: string, count: number): Promise<string> {
  const hash = crypto.createHash('sha256');
  for (let seq = 0; seq < count; seq++) {
    const row = (await db.prepare(`SELECT data FROM document_chunks WHERE document_id = ? AND seq = ?`).get(documentId, seq)) as { data: Buffer } | undefined;
    if (!row) throw new Error(`Missing chunk ${seq}`);
    hash.update(row.data);
  }
  return hash.digest('hex');
}

/**
 * Accepts bytes of any size and writes them as CHUNK_SIZE chunks. `finish()` writes the final
 * partial chunk. Used by the streaming and base64 upload routes.
 */
export class ChunkWriter {
  private pending: Buffer[] = [];
  private pendingBytes = 0;
  private seq = 0;
  bytes = 0;

  constructor(private readonly db: Db, private readonly documentId: string) {}

  async push(data: Buffer): Promise<void> {
    this.bytes += data.length;
    this.pending.push(data);
    this.pendingBytes += data.length;
    while (this.pendingBytes >= CHUNK_SIZE) {
      const all = Buffer.concat(this.pending);
      await putChunk(this.db, this.documentId, this.seq++, all.subarray(0, CHUNK_SIZE));
      const rest = all.subarray(CHUNK_SIZE);
      this.pending = rest.length ? [rest] : [];
      this.pendingBytes = rest.length;
    }
  }

  async finish(): Promise<void> {
    if (this.pendingBytes > 0 || this.seq === 0) {
      await putChunk(this.db, this.documentId, this.seq++, Buffer.concat(this.pending));
      this.pending = [];
      this.pendingBytes = 0;
    }
  }
}
