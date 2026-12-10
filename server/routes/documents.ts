import { Router, Response } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { Transform } from 'stream';
import { getDatabase } from '../db';
import { generateUuid, isValidKekEnvelopePayload } from '../crypto';
import { AuthenticatedRequest, requireAuth, requireCsrf } from '../middleware';
import { audit } from '../audit';
import { getStorageDir, resolveStoragePath } from '../storage';
import { hiddenBytes, LIVE_DOC, liveBytes, quotaError, RETENTION_MS } from '../retention';

export const documentsRouter = Router();

// Re-exported for existing importers; the helpers live in ../storage.
export { getStorageDir, resolveStoragePath } from '../storage';

/**
 * GET /api/documents
 * Lists all documents belonging to the authenticated user.
 */
documentsRouter.get('/', requireAuth, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const db = getDatabase();

  const docs = db.prepare(`
    SELECT 
      d.id, d.name, d.ciphertext_size, d.plaintext_size, d.mime_type, d.format_version,
      d.file_count, d.sha256_ciphertext, d.wrapped_key_owner, d.created_at, d.updated_at,
      (SELECT COUNT(*) FROM document_shares s WHERE s.document_id = d.id AND s.status = 'active') AS active_shares_count
    FROM documents d
    WHERE d.owner_id = ? AND ${LIVE_DOC}
    ORDER BY d.created_at DESC
  `).all(userId);

  res.json({
    documents: docs,
    usageBytes: liveBytes(db, userId),
    quotaBytes: req.user!.storageQuotaBytes,
    /** Recently deleted and archived files: not counted in usageBytes, removed after 7 days. */
    hiddenBytes: hiddenBytes(db, userId),
  });
});

/**
 * POST /api/documents
 * Ingests an encrypted .sbox file into the user's private vault.
 * Expects JSON payload with:
 * - name: string
 * - ciphertextBase64: string (the encrypted .sbox bytes)
 * - plaintextSize: number
 * - mimeType: string
 * - formatVersion: 1 | 2
 * - fileCount: number
 * - sha256Ciphertext: string
 * - wrappedKeyOwner: string
 */
documentsRouter.post('/', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const {
    name,
    ciphertextBase64,
    plaintextSize,
    mimeType,
    formatVersion,
    fileCount = 1,
    sha256Ciphertext,
    wrappedKeyOwner,
  } = req.body;

  if (!name || typeof name !== 'string') {
    res.status(400).json({ error: 'Valid document name required.' });
    return;
  }
  if (!ciphertextBase64 || typeof ciphertextBase64 !== 'string') {
    res.status(400).json({ error: 'Encrypted ciphertext payload required.' });
    return;
  }
  if (!isValidKekEnvelopePayload(wrappedKeyOwner)) {
    res.status(400).json({ error: 'Document key must be wrapped in a valid client-side KEK envelope.' });
    return;
  }

  // Decode buffer
  let cipherBuffer: Buffer;
  try {
    cipherBuffer = Buffer.from(ciphertextBase64, 'base64');
  } catch {
    res.status(400).json({ error: 'Invalid base64 payload.' });
    return;
  }

  const ciphertextSize = cipherBuffer.length;
  const db = getDatabase();

  // Storage quota check
  const overQuota = quotaError(db, userId, req.user!.storageQuotaBytes, ciphertextSize);
  if (overQuota) {
    audit(req, { userId, action: 'document.upload', resourceType: 'document', status: 'denied', details: { reason: 'quota_exceeded', sizeBytes: ciphertextSize } });
    res.status(413).json({ error: overQuota });
    return;
  }

  // Save to disk
  const docId = generateUuid();
  const storageDir = getStorageDir();
  const filePath = path.join(storageDir, `${docId}.sbox`);

  try {
    fs.writeFileSync(filePath, cipherBuffer);
  } catch {
    audit(req, { userId, action: 'document.upload', resourceType: 'document', resourceId: docId, status: 'failure', details: { reason: 'storage_write_failed' } });
    res.status(500).json({ error: 'Failed to write document to vault storage.' });
    return;
  }

  const now = Date.now();
  db.prepare(`
    INSERT INTO documents (
      id, owner_id, name, ciphertext_size, plaintext_size, mime_type, format_version,
      file_count, storage_path, sha256_ciphertext, wrapped_key_owner, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    docId,
    userId,
    name.trim(),
    ciphertextSize,
    Number.isSafeInteger(plaintextSize) ? plaintextSize : ciphertextSize,
    mimeType || 'application/octet-stream',
    [1, 2, 3].includes(formatVersion) ? formatVersion : 1,
    fileCount,
    filePath.replace(/\\/g, '/'),
    sha256Ciphertext || '',
    wrappedKeyOwner,
    now,
    now
  );
  audit(req, { userId, action: 'document.upload', resourceType: 'document', resourceId: docId, status: 'success', details: { sizeBytes: ciphertextSize, formatVersion: formatVersion === 2 ? 2 : 1, fileCount } });

  res.status(201).json({
    id: docId,
    name: name.trim(),
    ciphertextSize,
    formatVersion,
    createdAt: now,
  });
});

const SBOX_MAGIC = Buffer.from('SBOX', 'ascii');

class UploadAbort extends Error {
  constructor(public readonly status: number, public readonly reason: string, message: string) {
    super(message);
  }
}

/**
 * Best-effort removal of an upload temp file. On Windows the write stream may still hold the
 * handle for a moment after a failed pipeline, so retry briefly and never throw.
 */
async function removeQuietly(file: string): Promise<void> {
  try {
    await fs.promises.rm(file, { force: true, maxRetries: 10, retryDelay: 50 });
  } catch (err) {
    console.error('[SecureBox] Could not remove temporary upload file:', path.basename(file), err instanceof Error ? err.message : err);
  }
}

function headerString(req: AuthenticatedRequest, name: string): string | undefined {
  const v = req.headers[name];
  return typeof v === 'string' ? v : undefined;
}

/**
 * POST /api/documents/upload
 * Streaming binary upload for .sbox artifacts of any size up to the caller's remaining quota.
 * The request body is the raw ciphertext (Content-Type: application/octet-stream); it is written
 * straight to disk, never buffered or base64-encoded, and its SHA-256 is computed server-side as
 * it streams. Metadata travels in headers:
 *   X-SecureBox-Name            URI-encoded document name
 *   X-SecureBox-Wrapped-Key     base64url(KEK envelope JSON)
 *   X-SecureBox-Plaintext-Size  integer
 *   X-SecureBox-Format-Version  1 | 2 | 3
 *   X-SecureBox-File-Count      integer (optional, default 1)
 *   X-SecureBox-Mime            MIME type (optional)
 */
documentsRouter.post('/upload', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const docId = generateUuid();
  const storageDir = getStorageDir();
  const finalPath = path.join(storageDir, `${docId}.sbox`);
  const partPath = `${finalPath}.part`;

  try {
    if (!(req.headers['content-type'] || '').toLowerCase().startsWith('application/octet-stream')) {
      throw new UploadAbort(415, 'bad_content_type', 'Upload body must be application/octet-stream.');
    }

    let name: string;
    try {
      name = decodeURIComponent(headerString(req, 'x-securebox-name') ?? '').trim();
    } catch {
      throw new UploadAbort(400, 'bad_name', 'Valid document name required.');
    }
    if (!name || name.length > 255) throw new UploadAbort(400, 'bad_name', 'Valid document name required.');

    let wrappedKeyOwner = '';
    try {
      wrappedKeyOwner = Buffer.from(headerString(req, 'x-securebox-wrapped-key') ?? '', 'base64url').toString('utf8');
    } catch {
      /* validated below */
    }
    if (!isValidKekEnvelopePayload(wrappedKeyOwner)) {
      throw new UploadAbort(400, 'invalid_envelope', 'Document key must be wrapped in a valid client-side KEK envelope.');
    }

    const plaintextSize = Number(headerString(req, 'x-securebox-plaintext-size'));
    const formatVersion = Number(headerString(req, 'x-securebox-format-version'));
    const fileCount = Number(headerString(req, 'x-securebox-file-count') ?? '1');
    const mimeType = (headerString(req, 'x-securebox-mime') || 'application/octet-stream').slice(0, 255);
    if (!Number.isSafeInteger(plaintextSize) || plaintextSize < 0) throw new UploadAbort(400, 'bad_size', 'Invalid plaintext size.');
    if (![1, 2, 3].includes(formatVersion)) throw new UploadAbort(400, 'bad_format', 'Unsupported .sbox format version.');
    if (!Number.isSafeInteger(fileCount) || fileCount < 1) throw new UploadAbort(400, 'bad_file_count', 'Invalid file count.');

    const db = getDatabase();
    const quota = req.user!.storageQuotaBytes;
    const live = liveBytes(db, userId);
    // Room left under both limits: the quota for live files, and 2x quota including hidden ones.
    const remaining = Math.min(quota - live, 2 * quota - live - hiddenBytes(db, userId));
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > remaining) {
      throw new UploadAbort(413, 'quota_exceeded', quotaError(db, userId, quota, declared) ?? 'Storage quota exceeded. Please free up space before uploading.');
    }

    // Count, cap, hash and sniff the stream as it passes through to disk.
    const hash = crypto.createHash('sha256');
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
        cb(null, chunk);
      },
    });

    // Piped by hand rather than with stream.pipeline: pipeline destroys the request (and its
    // socket) on error, which would prevent the 413/400 response from ever reaching the client.
    await new Promise<void>((resolve, reject) => {
      const out = fs.createWriteStream(partPath, { flags: 'wx' });
      let settled = false;
      const fail = (e: unknown) => {
        if (settled) return;
        settled = true;
        req.unpipe(meter);
        meter.unpipe(out);
        out.destroy();
        reject(e);
      };
      meter.on('error', fail);
      out.on('error', fail);
      req.on('error', fail);
      req.on('aborted', () => fail(new UploadAbort(400, 'client_aborted', 'Upload was interrupted.')));
      out.on('finish', () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      });
      req.pipe(meter).pipe(out);
    });

    if (received < SBOX_MAGIC.length || !Buffer.concat(head).subarray(0, SBOX_MAGIC.length).equals(SBOX_MAGIC)) {
      throw new UploadAbort(400, 'not_sbox', 'Uploaded file is not a SecureBox .sbox artifact.');
    }

    fs.renameSync(partPath, finalPath);
    const now = Date.now();
    // Re-check quota at commit time so concurrent uploads cannot jointly overshoot it.
    const committed = db.transaction((): boolean => {
      if (quotaError(db, userId, req.user!.storageQuotaBytes, received)) return false;
      db.prepare(`
        INSERT INTO documents (
          id, owner_id, name, ciphertext_size, plaintext_size, mime_type, format_version,
          file_count, storage_path, sha256_ciphertext, wrapped_key_owner, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(docId, userId, name, received, plaintextSize, mimeType, formatVersion, fileCount, finalPath.replace(/\\/g, '/'), hash.digest('hex'), wrappedKeyOwner, now, now);
      return true;
    })();
    if (!committed) {
      await removeQuietly(finalPath);
      throw new UploadAbort(413, 'quota_exceeded', 'Storage quota exceeded. Please free up space before uploading.');
    }

    audit(req, { userId, action: 'document.upload', resourceType: 'document', resourceId: docId, status: 'success', details: { sizeBytes: received, formatVersion, fileCount, transport: 'binary' } });
    res.status(201).json({ id: docId, name, ciphertextSize: received, formatVersion, createdAt: now });
  } catch (err) {
    await removeQuietly(partPath);
    const abort = err instanceof UploadAbort ? err : null;
    audit(req, { userId, action: 'document.upload', resourceType: 'document', status: abort?.status === 413 ? 'denied' : 'failure', details: { reason: abort?.reason ?? 'stream_error', transport: 'binary' } });
    if (res.headersSent) return;
    if (abort) {
      // Stop reading an oversized or invalid body, but let the response reach the client first.
      // Reply, then discard whatever the client is still sending; Connection: close ends the socket.
      res.status(abort.status).set('Connection', 'close').json({ error: abort.message });
      req.resume();
      return;
    }
    res.status(500).json({ error: 'Failed to store document upload.' });
  }
});

/**
 * GET /api/documents/:id/download
 * Downloads the encrypted .sbox ciphertext artifact for client decryption.
 */
documentsRouter.get('/:id/download', requireAuth, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const db = getDatabase();

  // Object-level authorization: owner OR active share recipient
  const doc = db.prepare(`
    SELECT d.id, d.name, d.storage_path, d.wrapped_key_owner, d.owner_id
    FROM documents d
    WHERE d.id = ? AND ${LIVE_DOC} AND (
      d.owner_id = ? OR
      EXISTS (SELECT 1 FROM document_shares s WHERE s.document_id = d.id AND s.recipient_id = ? AND s.status = 'active' AND s.archive_id IS NULL)
    )
  `).get(docId, userId, userId) as {
    id: string;
    name: string;
    storage_path: string;
    wrapped_key_owner: string;
    owner_id: string;
  } | undefined;

  if (!doc) {
    audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }

  const resolvedPath = resolveStoragePath(doc.storage_path);
  if (!fs.existsSync(resolvedPath)) {
    audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'failure', details: { reason: 'artifact_missing' } });
    res.status(404).json({ error: 'Stored document artifact is missing on server.' });
    return;
  }

  audit(req, { userId, action: 'document.download', resourceType: 'document', resourceId: docId, status: 'success', details: { access: doc.owner_id === userId ? 'owner' : 'share_recipient' } });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${encodeURIComponent(doc.name)}.sbox"`);
  const stream = fs.createReadStream(resolvedPath);
  stream.pipe(res);
});

/**
 * PATCH /api/documents/:id/wrapped-key
 * Upgrades a legacy document's wrapped_key_owner to a client-side KEK-wrapped envelope.
 */
documentsRouter.patch('/:id/wrapped-key', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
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
  const current = db.prepare(`SELECT d.wrapped_key_owner FROM documents d WHERE d.id = ? AND d.owner_id = ? AND ${LIVE_DOC}`).get(docId, userId) as
    | { wrapped_key_owner: string }
    | undefined;
  if (current && isValidKekEnvelopePayload(current.wrapped_key_owner)) {
    audit(req, { userId, action: 'document.key_upgrade', resourceType: 'document', resourceId: docId, status: 'denied', details: { reason: 'already_wrapped' } });
    res.status(409).json({ error: 'This document key is already protected.' });
    return;
  }
  const result = current
    ? db.prepare(`UPDATE documents SET wrapped_key_owner = ?, updated_at = ? WHERE id = ? AND owner_id = ?`).run(wrappedKeyOwner, Date.now(), docId, userId)
    : { changes: 0 };

  if (result.changes === 0) {
    audit(req, { userId, action: 'document.key_upgrade', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  audit(req, { userId, action: 'document.key_upgrade', resourceType: 'document', resourceId: docId, status: 'success' });

  res.json({ message: 'Document key upgraded to zero-knowledge envelope.' });
});

/**
 * DELETE /api/documents/:id
 * Moves the document to "Recently deleted": hidden from the vault and from share recipients at
 * once, restorable for 7 days, then purged with its file and shares (see ../retention).
 */
documentsRouter.delete('/:id', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const db = getDatabase();
  const now = Date.now();

  const result = db.prepare(`UPDATE documents AS d SET deleted_at = ?, updated_at = ? WHERE d.id = ? AND d.owner_id = ? AND ${LIVE_DOC}`).run(now, now, docId, userId);
  if (result.changes === 0) {
    audit(req, { userId, action: 'document.delete', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }
  audit(req, { userId, action: 'document.delete', resourceType: 'document', resourceId: docId, status: 'success' });
  res.json({ message: 'Moved to Recently deleted. You can restore it for 7 days.', purgeAt: now + RETENTION_MS });
});

/**
 * GET /api/documents/deleted
 * The caller's recently deleted documents (not those inside an archived vault).
 */
documentsRouter.get('/deleted', requireAuth, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const docs = getDatabase()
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
documentsRouter.post('/:id/restore', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const db = getDatabase();
  const now = Date.now();
  const outcome = db.transaction((): 'ok' | 'missing' | 'quota' => {
    const doc = db
      .prepare(`SELECT ciphertext_size FROM documents WHERE id = ? AND owner_id = ? AND deleted_at IS NOT NULL AND archive_id IS NULL AND deleted_at + ? > ?`)
      .get(docId, userId, RETENTION_MS, now) as { ciphertext_size: number } | undefined;
    if (!doc) return 'missing';
    if (liveBytes(db, userId) + doc.ciphertext_size > req.user!.storageQuotaBytes) return 'quota';
    db.prepare(`UPDATE documents SET deleted_at = NULL, updated_at = ? WHERE id = ?`).run(now, docId);
    return 'ok';
  })();
  if (outcome !== 'ok') {
    audit(req, { userId, action: 'document.restore', resourceType: 'document', resourceId: docId, status: outcome === 'quota' ? 'denied' : 'failure', details: { reason: outcome } });
    res
      .status(outcome === 'quota' ? 413 : 404)
      .json({ error: outcome === 'quota' ? 'Not enough free space to restore this file. Free up space and try again.' : 'This file can no longer be restored.' });
    return;
  }
  audit(req, { userId, action: 'document.restore', resourceType: 'document', resourceId: docId, status: 'success' });
  res.json({ message: 'File restored.' });
});
