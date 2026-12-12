import express, { Router, Response } from 'express';
import crypto from 'crypto';
import { Transform } from 'stream';
import { getDatabase, type Db } from '../db.js';
import { requireVerifiedEmail } from '../emailVerification.js';
import { generateUuid, isValidKekEnvelopePayload } from '../crypto.js';
import { AuthenticatedRequest, requireAuth, requireCsrf } from '../middleware.js';
import { audit } from '../audit.js';
import { activeShare, hiddenBytes, LIVE_DOC, purgeSharedFiles, quotaError, receivedBytes, RETENTION_MS, usedBytes } from '../retention.js';
import {
  CHUNK_SIZE,
  ChunkWriter,
  chunkCount,
  DB_STORAGE,
  deleteChunks,
  hashStoredChunks,
  putChunk,
  readChunk,
  type StoredDoc,
} from '../blobstore.js';

export const documentsRouter = Router();

// The vault is unavailable until the account's email is confirmed (see ../emailVerification).
documentsRouter.use(requireVerifiedEmail);

// Re-exported for existing importers; the helpers live in ../storage.
export { getStorageDir, resolveStoragePath } from '../storage.js';

const SBOX_MAGIC = Buffer.from('SBOX', 'ascii');

/** Chunked uploads one account may have in flight at once. */
const MAX_PENDING_UPLOADS = 3;

class UploadAbort extends Error {
  constructor(public readonly status: number, public readonly reason: string, message: string) {
    super(message);
  }
}

interface UploadMeta {
  name: string;
  wrappedKeyOwner: string;
  plaintextSize: number;
  formatVersion: 1 | 2 | 3;
  fileCount: number;
  mimeType: string;
  /** Uploaded only to be sent: hidden from the vault, removed once no share is active. */
  shareOnly: boolean;
}

/** Validates upload metadata (from JSON or headers). Throws UploadAbort(400) on bad input. */
function parseUploadMeta(raw: {
  name: unknown;
  wrappedKeyOwner: unknown;
  plaintextSize: unknown;
  formatVersion: unknown;
  fileCount?: unknown;
  mimeType?: unknown;
  purpose?: unknown;
}): UploadMeta {
  const name = typeof raw.name === 'string' ? raw.name.trim() : '';
  if (!name || name.length > 255) throw new UploadAbort(400, 'bad_name', 'Valid document name required.');
  if (!isValidKekEnvelopePayload(raw.wrappedKeyOwner)) {
    throw new UploadAbort(400, 'invalid_envelope', 'Document key must be wrapped in a valid client-side KEK envelope.');
  }
  const plaintextSize = Number(raw.plaintextSize);
  const formatVersion = Number(raw.formatVersion);
  const fileCount = Number(raw.fileCount ?? 1);
  if (!Number.isSafeInteger(plaintextSize) || plaintextSize < 0) throw new UploadAbort(400, 'bad_size', 'Invalid plaintext size.');
  if (![1, 2, 3].includes(formatVersion)) throw new UploadAbort(400, 'bad_format', 'Unsupported .sbox format version.');
  if (!Number.isSafeInteger(fileCount) || fileCount < 1) throw new UploadAbort(400, 'bad_file_count', 'Invalid file count.');
  const mimeType = (typeof raw.mimeType === 'string' && raw.mimeType ? raw.mimeType : 'application/octet-stream').slice(0, 255);
  if (raw.purpose !== undefined && raw.purpose !== 'vault' && raw.purpose !== 'share') {
    throw new UploadAbort(400, 'bad_purpose', 'Invalid upload purpose.');
  }
  return {
    name,
    wrappedKeyOwner: raw.wrappedKeyOwner as string,
    plaintextSize,
    formatVersion: formatVersion as 1 | 2 | 3,
    fileCount,
    mimeType,
    shareOnly: raw.purpose === 'share',
  };
}

/** Bytes still free for this user: under the quota, and under 2x quota counting hidden files. */
async function remainingBytes(db: Db, userId: string, quota: number): Promise<number> {
  const live = await usedBytes(db, userId);
  const reserved = (
    (await db.prepare(`SELECT COALESCE(SUM(total_size), 0) AS n FROM pending_uploads WHERE owner_id = ?`).get(userId)) as { n: number }
  ).n;
  return Math.min(quota - live, 2 * quota - live - (await hiddenBytes(db, userId))) - reserved;
}

/** Inserts the document row once its bytes are stored. Returns false if it no longer fits the quota. */
async function commitDocument(
  db: Db,
  req: AuthenticatedRequest,
  docId: string,
  meta: UploadMeta,
  size: number,
  sha256: string
): Promise<{ committed: boolean; createdAt: number }> {
  const userId = req.user!.id;
  const now = Date.now();
  // Re-check quota at commit time so concurrent uploads cannot jointly overshoot it.
  const committed = await db.transaction(async (tx) => {
    if (await quotaError(tx, userId, req.user!.storageQuotaBytes, size)) return false;
    await tx
      .prepare(`
        INSERT INTO documents (
          id, owner_id, name, ciphertext_size, plaintext_size, mime_type, format_version,
          file_count, storage_path, sha256_ciphertext, wrapped_key_owner, created_at, updated_at, share_only
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `)
      .run(docId, userId, meta.name, size, meta.plaintextSize, meta.mimeType, meta.formatVersion, meta.fileCount, DB_STORAGE, sha256, meta.wrappedKeyOwner, now, now, meta.shareOnly ? 1 : 0);
    return true;
  });
  return { committed, createdAt: now };
}

function sendUploadError(req: AuthenticatedRequest, res: Response, err: unknown, transport: string): void {
  const abort = err instanceof UploadAbort ? err : null;
  void audit(req, {
    userId: req.user!.id,
    action: 'document.upload',
    resourceType: 'document',
    status: abort?.status === 413 ? 'denied' : 'failure',
    details: { reason: abort?.reason ?? 'server_error', transport },
  });
  if (res.headersSent) return;
  if (abort) {
    res.status(abort.status).json({ error: abort.message });
    return;
  }
  console.error('[SecureBox] Upload failed:', err instanceof Error ? err.message : err);
  res.status(500).json({ error: 'Failed to store document upload.' });
}

/**
 * GET /api/documents
 * Lists the vault (documents uploaded only to be sent are not part of it, but count as usage).
 */
documentsRouter.get('/', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const db = getDatabase();

  // Refreshing the vault settles storage first: this user's sent-only files whose shares were all
  // revoked or have expired are removed for good, so usageBytes reflects only what still exists.
  // Idempotent, and limited to data no one can use any more. Best effort: a failure here must not
  // stop the vault from loading; periodic maintenance retries it.
  try {
    await purgeSharedFiles(Date.now(), userId);
  } catch (err) {
    console.error('[SecureBox] Vault refresh cleanup failed:', err instanceof Error ? err.message : err);
  }

  const docs = await db
    .prepare(`
      SELECT
        d.id, d.name, d.ciphertext_size, d.plaintext_size, d.mime_type, d.format_version,
        d.file_count, d.sha256_ciphertext, d.wrapped_key_owner, d.created_at, d.updated_at,
        (SELECT COUNT(*) FROM document_shares s WHERE s.document_id = d.id AND ${activeShare('s')}) AS active_shares_count
      FROM documents d
      WHERE d.owner_id = ? AND ${LIVE_DOC} AND d.share_only = 0
      ORDER BY d.created_at DESC
    `)
    .all(userId);

  const received = await receivedBytes(db, userId);
  res.json({
    documents: docs,
    /** Storage in use: the user's own files plus files actively shared with them (receivedBytes). */
    usageBytes: (await usedBytes(db, userId)),
    receivedBytes: received,
    quotaBytes: req.user!.storageQuotaBytes,
    /** Recently deleted and archived files: not counted in usageBytes, removed after 7 days. */
    hiddenBytes: await hiddenBytes(db, userId),
  });
});

/**
 * POST /api/documents   (legacy JSON upload, base64 ciphertext; kept for older clients)
 */
documentsRouter.post('/', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = generateUuid();
  const db = getDatabase();
  try {
    const { ciphertextBase64, sha256Ciphertext: _ignored, ...rest } = req.body ?? {};
    if (!ciphertextBase64 || typeof ciphertextBase64 !== 'string') {
      throw new UploadAbort(400, 'bad_payload', 'Encrypted ciphertext payload required.');
    }
    const meta = parseUploadMeta({ ...rest, plaintextSize: rest.plaintextSize ?? 0, formatVersion: [1, 2, 3].includes(rest.formatVersion) ? rest.formatVersion : 1 });
    const cipherBuffer = Buffer.from(ciphertextBase64, 'base64');
    const overQuota = await quotaError(db, userId, req.user!.storageQuotaBytes, cipherBuffer.length);
    if (overQuota) throw new UploadAbort(413, 'quota_exceeded', overQuota);

    const writer = new ChunkWriter(db, docId);
    await writer.push(cipherBuffer);
    await writer.finish();
    const sha = crypto.createHash('sha256').update(cipherBuffer).digest('hex');
    const { committed, createdAt } = await commitDocument(db, req, docId, meta, cipherBuffer.length, sha);
    if (!committed) {
      await deleteChunks(db, docId);
      throw new UploadAbort(413, 'quota_exceeded', 'Storage quota exceeded. Please free up space before uploading.');
    }
    void audit(req, { userId, action: 'document.upload', resourceType: 'document', resourceId: docId, status: 'success', details: { sizeBytes: cipherBuffer.length, formatVersion: meta.formatVersion, fileCount: meta.fileCount } });
    res.status(201).json({ id: docId, name: meta.name, ciphertextSize: cipherBuffer.length, formatVersion: meta.formatVersion, createdAt });
  } catch (err) {
    await deleteChunks(db, docId).catch(() => {});
    sendUploadError(req, res, err, 'json');
  }
});

function headerString(req: AuthenticatedRequest, name: string): string | undefined {
  const v = req.headers[name];
  return typeof v === 'string' ? v : undefined;
}

/**
 * POST /api/documents/upload
 * Streaming binary upload in one request (fine on a server with no body limit; serverless hosts
 * cap bodies at ~4.5 MB, so the web app uses the chunked /uploads flow below). The body is the raw
 * ciphertext; it is stored in chunks as it streams and hashed server-side. Metadata in headers:
 *   X-SecureBox-Name            URI-encoded document name
 *   X-SecureBox-Wrapped-Key     base64url(KEK envelope JSON)
 *   X-SecureBox-Plaintext-Size  integer
 *   X-SecureBox-Format-Version  1 | 2 | 3
 *   X-SecureBox-File-Count      integer (optional, default 1)
 *   X-SecureBox-Mime            MIME type (optional)
 *   X-SecureBox-Purpose         'vault' (default) | 'share'
 */
documentsRouter.post('/upload', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = generateUuid();
  const db = getDatabase();

  try {
    if (!(req.headers['content-type'] || '').toLowerCase().startsWith('application/octet-stream')) {
      throw new UploadAbort(415, 'bad_content_type', 'Upload body must be application/octet-stream.');
    }
    let name = '';
    try {
      name = decodeURIComponent(headerString(req, 'x-securebox-name') ?? '');
    } catch {
      throw new UploadAbort(400, 'bad_name', 'Valid document name required.');
    }
    let wrappedKeyOwner = '';
    try {
      wrappedKeyOwner = Buffer.from(headerString(req, 'x-securebox-wrapped-key') ?? '', 'base64url').toString('utf8');
    } catch {
      /* validated below */
    }
    const meta = parseUploadMeta({
      name,
      wrappedKeyOwner,
      plaintextSize: headerString(req, 'x-securebox-plaintext-size'),
      formatVersion: headerString(req, 'x-securebox-format-version'),
      fileCount: headerString(req, 'x-securebox-file-count') ?? '1',
      mimeType: headerString(req, 'x-securebox-mime'),
      purpose: headerString(req, 'x-securebox-purpose'),
    });

    const remaining = await remainingBytes(db, userId, req.user!.storageQuotaBytes);
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > remaining) {
      throw new UploadAbort(
        413,
        'quota_exceeded',
        (await quotaError(db, userId, req.user!.storageQuotaBytes, declared)) ?? 'Storage quota exceeded. Please free up space before uploading.'
      );
    }

    // Count, cap, hash and sniff the stream as it passes through to the chunk store.
    const hash = crypto.createHash('sha256');
    const writer = new ChunkWriter(db, docId);
    let received = 0;
    const head: Buffer[] = [];
    const meter = new Transform({
      transform(chunk: Buffer, _enc, cb) {
        received += chunk.length;
        if (received > remaining) {
          cb(new UploadAbort(413, 'quota_exceeded', 'Storage quota exceeded. Please free up space before uploading.'));
          return;
        }
        if (received - chunk.length < SBOX_MAGIC.length) head.push(chunk);
        hash.update(chunk);
        writer.push(chunk).then(() => cb(), cb);
      },
    });

    // Piped by hand rather than with stream.pipeline: pipeline destroys the request (and its
    // socket) on error, which would prevent the 413/400 response from ever reaching the client.
    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const fail = (e: unknown) => {
        if (settled) return;
        settled = true;
        req.unpipe(meter);
        reject(e);
      };
      meter.on('error', fail);
      req.on('error', fail);
      req.on('aborted', () => fail(new UploadAbort(400, 'client_aborted', 'Upload was interrupted.')));
      meter.on('finish', () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      });
      req.pipe(meter);
      meter.resume();
    });
    await writer.finish();

    if (received < SBOX_MAGIC.length || !Buffer.concat(head).subarray(0, SBOX_MAGIC.length).equals(SBOX_MAGIC)) {
      throw new UploadAbort(400, 'not_sbox', 'Uploaded file is not a SecureBox .sbox artifact.');
    }

    const { committed, createdAt } = await commitDocument(db, req, docId, meta, received, hash.digest('hex'));
    if (!committed) throw new UploadAbort(413, 'quota_exceeded', 'Storage quota exceeded. Please free up space before uploading.');

    void audit(req, { userId, action: 'document.upload', resourceType: 'document', resourceId: docId, status: 'success', details: { sizeBytes: received, formatVersion: meta.formatVersion, fileCount: meta.fileCount, transport: 'binary' } });
    res.status(201).json({ id: docId, name: meta.name, ciphertextSize: received, formatVersion: meta.formatVersion, createdAt });
  } catch (err) {
    await deleteChunks(db, docId).catch(() => {});
    const abort = err instanceof UploadAbort ? err : null;
    if (abort && !res.headersSent) {
      // Reply, then discard whatever the client is still sending; Connection: close ends the socket.
      res.set('Connection', 'close');
      sendUploadError(req, res, err, 'binary');
      req.resume();
      return;
    }
    sendUploadError(req, res, err, 'binary');
  }
});

/**
 * POST /api/documents/uploads   { name, wrappedKeyOwner, plaintextSize, formatVersion, fileCount?,
 *                                 mimeType?, purpose?: 'vault' | 'share', totalSize }
 * Starts a chunked upload: every request stays under serverless body limits. Reserves totalSize
 * against the quota. Returns { uploadId, chunkSize }; then PUT each chunk and POST complete.
 */
documentsRouter.post('/uploads', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const db = getDatabase();
  try {
    const meta = parseUploadMeta(req.body ?? {});
    const totalSize = Number(req.body?.totalSize);
    if (!Number.isSafeInteger(totalSize) || totalSize < SBOX_MAGIC.length) {
      throw new UploadAbort(400, 'bad_size', 'Invalid upload size.');
    }
    const uploadId = generateUuid();
    await db.transaction(async (tx) => {
      const { n } = (await tx.prepare(`SELECT COUNT(*) AS n FROM pending_uploads WHERE owner_id = ?`).get(userId)) as { n: number };
      if (n >= MAX_PENDING_UPLOADS) throw new UploadAbort(429, 'too_many_uploads', 'Too many uploads in progress. Wait for them to finish.');
      if (totalSize > (await remainingBytes(tx, userId, req.user!.storageQuotaBytes))) {
        throw new UploadAbort(
          413,
          'quota_exceeded',
          (await quotaError(tx, userId, req.user!.storageQuotaBytes, totalSize)) ?? 'Storage quota exceeded. Please free up space before uploading.'
        );
      }
      await tx
        .prepare(`INSERT INTO pending_uploads (id, owner_id, meta, total_size, received, next_seq, created_at) VALUES (?, ?, ?, ?, 0, 0, ?)`)
        .run(uploadId, userId, JSON.stringify(meta), totalSize, Date.now());
    });
    res.status(201).json({ uploadId, chunkSize: CHUNK_SIZE, chunkCount: chunkCount(totalSize) });
  } catch (err) {
    sendUploadError(req, res, err, 'chunked');
  }
});

/**
 * PUT /api/documents/uploads/:id/chunks/:seq   (body: raw chunk, application/octet-stream)
 * Chunks arrive in order; each but the last is exactly chunkSize bytes. Re-sending the last
 * accepted chunk (e.g. after a network retry) succeeds without storing it twice.
 */
documentsRouter.put(
  '/uploads/:id/chunks/:seq',
  requireAuth,
  requireCsrf,
  express.raw({ type: 'application/octet-stream', limit: CHUNK_SIZE + 1024 }),
  async (req: AuthenticatedRequest, res: Response): Promise<void> => {
    const userId = req.user!.id;
    const uploadId = String(req.params.id);
    const seq = Number(req.params.seq);
    const db = getDatabase();
    try {
      const body = Buffer.isBuffer(req.body) ? req.body : null;
      if (!body || body.length === 0) throw new UploadAbort(400, 'bad_chunk', 'Chunk body must be non-empty application/octet-stream.');
      if (!Number.isSafeInteger(seq) || seq < 0) throw new UploadAbort(400, 'bad_chunk', 'Invalid chunk number.');

      const result = await db.transaction(async (tx) => {
        const up = (await tx.prepare(`SELECT total_size, received, next_seq FROM pending_uploads WHERE id = ? AND owner_id = ?`).get(uploadId, userId)) as
          | { total_size: number; received: number; next_seq: number }
          | undefined;
        if (!up) throw new UploadAbort(404, 'unknown_upload', 'Upload not found or expired.');

        if (seq < up.next_seq) {
          const prev = (await tx.prepare(`SELECT length(data) AS n FROM document_chunks WHERE document_id = ? AND seq = ?`).get(uploadId, seq)) as { n: number } | undefined;
          if (prev && prev.n === body.length) return { received: up.received, duplicate: true };
          throw new UploadAbort(409, 'chunk_conflict', 'That chunk was already received with different content.');
        }
        if (seq !== up.next_seq) throw new UploadAbort(409, 'out_of_order', `Expected chunk ${up.next_seq}.`);

        const after = up.received + body.length;
        if (after > up.total_size) throw new UploadAbort(400, 'too_large', 'Chunk exceeds the declared upload size.');
        if (after < up.total_size && body.length !== CHUNK_SIZE) {
          throw new UploadAbort(400, 'bad_chunk_size', `Every chunk but the last must be ${CHUNK_SIZE} bytes.`);
        }
        if (seq === 0 && !body.subarray(0, SBOX_MAGIC.length).equals(SBOX_MAGIC)) {
          throw new UploadAbort(400, 'not_sbox', 'Uploaded file is not a SecureBox .sbox artifact.');
        }
        await putChunk(tx, uploadId, seq, body);
        await tx.prepare(`UPDATE pending_uploads SET received = ?, next_seq = ? WHERE id = ?`).run(after, seq + 1, uploadId);
        return { received: after, duplicate: false };
      });
      res.json(result);
    } catch (err) {
      sendUploadError(req, res, err, 'chunked');
    }
  }
);

/**
 * POST /api/documents/uploads/:id/complete
 * Verifies every byte arrived, hashes the stored chunks and turns the upload into a document.
 */
documentsRouter.post('/uploads/:id/complete', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const uploadId = String(req.params.id);
  const db = getDatabase();
  try {
    const up = (await db.prepare(`SELECT meta, total_size, received FROM pending_uploads WHERE id = ? AND owner_id = ?`).get(uploadId, userId)) as
      | { meta: string; total_size: number; received: number }
      | undefined;
    if (!up) throw new UploadAbort(404, 'unknown_upload', 'Upload not found or expired.');
    if (up.received !== up.total_size) throw new UploadAbort(400, 'incomplete', 'Upload is incomplete.');

    const meta = JSON.parse(up.meta) as UploadMeta;
    const sha = await hashStoredChunks(db, uploadId, chunkCount(up.total_size));
    const { committed, createdAt } = await commitDocument(db, req, uploadId, meta, up.total_size, sha);
    await db.prepare(`DELETE FROM pending_uploads WHERE id = ?`).run(uploadId);
    if (!committed) {
      await deleteChunks(db, uploadId);
      throw new UploadAbort(413, 'quota_exceeded', 'Storage quota exceeded. Please free up space before uploading.');
    }
    void audit(req, { userId, action: 'document.upload', resourceType: 'document', resourceId: uploadId, status: 'success', details: { sizeBytes: up.total_size, formatVersion: meta.formatVersion, fileCount: meta.fileCount, transport: 'chunked', shareOnly: meta.shareOnly } });
    res.status(201).json({ id: uploadId, name: meta.name, ciphertextSize: up.total_size, formatVersion: meta.formatVersion, createdAt });
  } catch (err) {
    sendUploadError(req, res, err, 'chunked');
  }
});

/** A document the caller may read: their own, or one shared with them through a usable share. */
async function findReadableDoc(db: Db, docId: string, userId: string): Promise<(StoredDoc & { name: string; owner_id: string }) | undefined> {
  return (await db
    .prepare(`
      SELECT d.id, d.name, d.storage_path, d.ciphertext_size, d.owner_id
      FROM documents d
      WHERE d.id = ? AND ${LIVE_DOC} AND (
        d.owner_id = ? OR
        EXISTS (SELECT 1 FROM document_shares s WHERE s.document_id = d.id AND s.recipient_id = ? AND s.archive_id IS NULL AND ${activeShare('s')})
      )
    `)
    .get(docId, userId, userId)) as (StoredDoc & { name: string; owner_id: string }) | undefined;
}

/**
 * GET /api/documents/:id/manifest -> { size, chunkSize, chunkCount }
 * First step of a chunked download (each chunk response stays under serverless limits).
 */
documentsRouter.get('/:id/manifest', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const doc = await findReadableDoc(getDatabase(), docId, userId);
  if (!doc) {
    void audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  void audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'success', details: { access: doc.owner_id === userId ? 'owner' : 'share_recipient', transport: 'chunked' } });
  res.json({ size: doc.ciphertext_size, chunkSize: CHUNK_SIZE, chunkCount: chunkCount(doc.ciphertext_size) });
});

/** GET /api/documents/:id/chunks/:seq -> raw chunk bytes */
documentsRouter.get('/:id/chunks/:seq', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const db = getDatabase();
  const doc = await findReadableDoc(db, String(req.params.id), req.user!.id);
  const chunk = doc ? await readChunk(db, doc, Number(req.params.seq)) : null;
  if (!chunk) {
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Length', String(chunk.length));
  res.end(chunk);
});

/**
 * GET /api/documents/:id/download
 * The whole .sbox in one response (streamed chunk by chunk). The web app uses manifest + chunks.
 */
documentsRouter.get('/:id/download', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const db = getDatabase();
  const doc = await findReadableDoc(db, docId, userId);
  if (!doc) {
    void audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  const first = await readChunk(db, doc, 0);
  if (!first) {
    void audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'failure', details: { reason: 'artifact_missing' } });
    res.status(404).json({ error: 'Stored document artifact is missing on server.' });
    return;
  }

  void audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'success', details: { access: doc.owner_id === userId ? 'owner' : 'share_recipient' } });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Length', String(doc.ciphertext_size));
  res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(doc.name)}.sbox"`);
  const count = chunkCount(doc.ciphertext_size);
  for (let seq = 0; seq < count; seq++) {
    const chunk = seq === 0 ? first : await readChunk(db, doc, seq);
    if (!chunk) {
      res.destroy(new Error('chunk missing'));
      return;
    }
    if (!res.write(chunk)) await new Promise((r) => res.once('drain', r));
  }
  res.end();
});

/**
 * POST /api/documents/:id/keep
 * Moves a document that was uploaded only to be sent into the vault, so it no longer expires
 * with its shares.
 */
documentsRouter.post('/:id/keep', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const result = await getDatabase()
    .prepare(`UPDATE documents AS d SET share_only = 0, updated_at = ? WHERE d.id = ? AND d.owner_id = ? AND ${LIVE_DOC}`)
    .run(Date.now(), docId, userId);
  if (result.changes === 0) {
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  void audit(req, { userId, action: 'document.keep', resourceType: 'document', resourceId: docId, status: 'success' });
  res.json({ message: 'Saved to your vault.' });
});

/**
 * PATCH /api/documents/:id/wrapped-key
 * Upgrades a legacy document's wrapped_key_owner to a client-side KEK-wrapped envelope.
 */
documentsRouter.patch('/:id/wrapped-key', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const { wrappedKeyOwner } = req.body;

  if (!isValidKekEnvelopePayload(wrappedKeyOwner)) {
    res.status(400).json({ error: 'Document key must be wrapped in a valid client-side KEK envelope.' });
    return;
  }

  // Only upgrades a key that is not yet wrapped. A KEK envelope is never overwritten here, or a
  // stolen session could replace every document key with garbage and destroy the vault.
  const db = getDatabase();
  const current = (await db.prepare(`SELECT d.wrapped_key_owner FROM documents d WHERE d.id = ? AND d.owner_id = ? AND ${LIVE_DOC}`).get(docId, userId)) as
    | { wrapped_key_owner: string }
    | undefined;
  if (current && isValidKekEnvelopePayload(current.wrapped_key_owner)) {
    void audit(req, { userId, action: 'document.key_upgrade', resourceType: 'document', resourceId: docId, status: 'denied', details: { reason: 'already_wrapped' } });
    res.status(409).json({ error: 'This document key is already protected.' });
    return;
  }
  const result = current
    ? await db.prepare(`UPDATE documents SET wrapped_key_owner = ?, updated_at = ? WHERE id = ? AND owner_id = ?`).run(wrappedKeyOwner, Date.now(), docId, userId)
    : { changes: 0 };

  if (result.changes === 0) {
    void audit(req, { userId, action: 'document.key_upgrade', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  void audit(req, { userId, action: 'document.key_upgrade', resourceType: 'document', resourceId: docId, status: 'success' });

  res.json({ message: 'Document key upgraded to zero-knowledge envelope.' });
});

/**
 * DELETE /api/documents/:id
 * Moves the document to "Recently deleted": hidden from the vault and from share recipients at
 * once, restorable for 7 days, then purged with its bytes and shares (see ../retention).
 */
documentsRouter.delete('/:id', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const now = Date.now();

  const result = await getDatabase()
    .prepare(`UPDATE documents AS d SET deleted_at = ?, updated_at = ? WHERE d.id = ? AND d.owner_id = ? AND ${LIVE_DOC}`)
    .run(now, now, docId, userId);
  if (result.changes === 0) {
    void audit(req, { userId, action: 'document.delete', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  void audit(req, { userId, action: 'document.delete', resourceType: 'document', resourceId: docId, status: 'success' });
  res.json({ message: 'Moved to Recently deleted. You can restore it for 7 days.', purgeAt: now + RETENTION_MS });
});

/**
 * GET /api/documents/deleted
 * The caller's recently deleted documents (not those inside an archived vault).
 */
documentsRouter.get('/deleted', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docs = await getDatabase()
    .prepare(`
      SELECT d.id, d.name, d.ciphertext_size, d.plaintext_size, d.mime_type, d.format_version, d.file_count,
        d.wrapped_key_owner, d.created_at, d.deleted_at, d.deleted_at + ? AS purge_at
      FROM documents d
      WHERE d.owner_id = ? AND d.deleted_at IS NOT NULL AND d.archive_id IS NULL AND d.deleted_at + ? > ?
      ORDER BY d.deleted_at DESC
    `)
    .all(RETENTION_MS, userId, RETENTION_MS, Date.now());
  res.json({ documents: docs });
});

/**
 * POST /api/documents/:id/restore
 * Brings a recently deleted document back (its shares become visible again). Counts toward the
 * quota again, so it must fit.
 */
documentsRouter.post('/:id/restore', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const now = Date.now();
  const outcome = await getDatabase().transaction(async (db): Promise<'ok' | 'missing' | 'quota'> => {
    const doc = (await db
      .prepare(`SELECT ciphertext_size FROM documents WHERE id = ? AND owner_id = ? AND deleted_at IS NOT NULL AND archive_id IS NULL AND deleted_at + ? > ?`)
      .get(docId, userId, RETENTION_MS, now)) as { ciphertext_size: number } | undefined;
    if (!doc) return 'missing';
    if ((await usedBytes(db, userId)) + doc.ciphertext_size > req.user!.storageQuotaBytes) return 'quota';
    await db.prepare(`UPDATE documents SET deleted_at = NULL, updated_at = ? WHERE id = ?`).run(now, docId);
    return 'ok';
  });
  if (outcome !== 'ok') {
    void audit(req, { userId, action: 'document.restore', resourceType: 'document', resourceId: docId, status: outcome === 'quota' ? 'denied' : 'failure', details: { reason: outcome } });
    res
      .status(outcome === 'quota' ? 413 : 404)
      .json({ error: outcome === 'quota' ? 'Not enough free space to restore this file. Free up space and try again.' : 'This file can no longer be restored.' });
    return;
  }
  void audit(req, { userId, action: 'document.restore', resourceType: 'document', resourceId: docId, status: 'success' });
  res.json({ message: 'File restored.' });
});
