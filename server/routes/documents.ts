import { Router, Response } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { Transform } from 'stream';
import { getDatabase } from '../db';
import { generateUuid, isValidKekEnvelopePayload } from '../crypto';
import { AuthenticatedRequest, requireAuth, requireCsrf } from '../middleware';
import { audit } from '../audit';

export const documentsRouter = Router();

function getStorageDir(): string {
  const dir = process.env.VAULT_STORAGE_DIR || './data/vault_storage';
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  return dir;
}

/**
 * Resolves a stored document path across OS/container boundaries (e.g. Windows
 * backslashes or a relocated VAULT_STORAGE_DIR).
 */
export function resolveStoragePath(storedPath: string): string {
  const normalized = storedPath.replace(/\\/g, '/');
  const relocated = path.join(getStorageDir(), path.posix.basename(normalized));
  if (fs.existsSync(relocated)) {
    return relocated;
  }
  if (fs.existsSync(normalized)) {
    return normalized;
  }
  return normalized;
}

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
    WHERE d.owner_id = ?
    ORDER BY d.created_at DESC
  `).all(userId);

  // Storage usage calculation
  const usageRow = db.prepare(`
    SELECT COALESCE(SUM(ciphertext_size), 0) AS total_used FROM documents WHERE owner_id = ?
  `).get(userId) as { total_used: number };

  res.json({
    documents: docs,
    usageBytes: usageRow.total_used,
    quotaBytes: req.user!.storageQuotaBytes,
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
  const usageRow = db.prepare(`
    SELECT COALESCE(SUM(ciphertext_size), 0) AS total_used FROM documents WHERE owner_id = ?
  `).get(userId) as { total_used: number };

  if (usageRow.total_used + ciphertextSize > req.user!.storageQuotaBytes) {
    audit(req, { userId, action: 'document.upload', resourceType: 'document', status: 'denied', details: { reason: 'quota_exceeded', sizeBytes: ciphertextSize } });
    res.status(413).json({ error: 'Storage quota exceeded. Please free up space before uploading.' });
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
    const used = (db.prepare(`SELECT COALESCE(SUM(ciphertext_size), 0) AS total_used FROM documents WHERE owner_id = ?`).get(userId) as { total_used: number }).total_used;
    const remaining = req.user!.storageQuotaBytes - used;
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > remaining) {
      throw new UploadAbort(413, 'quota_exceeded', 'Storage quota exceeded. Please free up space before uploading.');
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
      const usedNow = (db.prepare(`SELECT COALESCE(SUM(ciphertext_size), 0) AS total_used FROM documents WHERE owner_id = ?`).get(userId) as { total_used: number }).total_used;
      if (usedNow + received > req.user!.storageQuotaBytes) return false;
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
    WHERE d.id = ? AND (
      d.owner_id = ? OR 
      EXISTS (SELECT 1 FROM document_shares s WHERE s.document_id = d.id AND s.recipient_id = ? AND s.status = 'active')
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

  const db = getDatabase();
  const result = db.prepare(`
    UPDATE documents SET wrapped_key_owner = ?, updated_at = ?
    WHERE id = ? AND owner_id = ?
  `).run(wrappedKeyOwner, Date.now(), docId, userId);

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
 * Permanently deletes the document artifact and records.
 */
documentsRouter.delete('/:id', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const docId = String(req.params.id);
  const db = getDatabase();

  // Strict ownership check
  const doc = db.prepare(`SELECT id, storage_path FROM documents WHERE id = ? AND owner_id = ?`).get(docId, userId) as {
    id: string;
    storage_path: string;
  } | undefined;

  if (!doc) {
    audit(req, { userId, action: 'document.delete', resourceType: 'document', resourceId: docId, status: 'denied' });
    res.status(404).json({ error: 'Document not found or access denied.' });
    return;
  }

  // Remove file from disk
  const resolvedPath = resolveStoragePath(doc.storage_path);
  if (fs.existsSync(resolvedPath)) {
    try {
      fs.unlinkSync(resolvedPath);
    } catch {
      // Continue to remove DB entry even if disk file error
    }
  }

  // Cascade delete cleans up document_shares
  db.prepare(`DELETE FROM documents WHERE id = ?`).run(docId);
  audit(req, { userId, action: 'document.delete', resourceType: 'document', resourceId: docId, status: 'success' });

  res.json({ message: 'Document permanently deleted from vault.' });
});
