import { Router, Response } from 'express';
import { getDatabase, type Db } from '../db.js';
import { requireVerifiedEmail } from '../emailVerification.js';
import { generateUuid, isValidKekEnvelopePayload } from '../crypto.js';
import { AuthenticatedRequest, requireAuth, requireCsrf } from '../middleware.js';
import { audit } from '../audit.js';
import { activeShare, LIVE_DOC, purgeSharedFiles, quotaError } from '../retention.js';
import { DB_STORAGE, chunkCount, putChunk, readChunk } from '../blobstore.js';

/**
 * Libraries: named folders ("projects") that group documents, typically the files two people
 * exchange. A library belongs to one user and only ever holds documents that user owns:
 *  - own vault file          -> filed as is
 *  - file the user sent      -> filed as is (a send-only upload is moved into the vault first)
 *  - file the user received  -> copied into the user's own storage first, with the document key
 *                               re-wrapped in the browser under the user's KEK. The copy outlives
 *                               the share (shares expire), and the sender keeps full control of
 *                               their own copy.
 * Removing an item or a whole library never deletes a document; documents are deleted from the vault.
 */
export const librariesRouter = Router();

librariesRouter.use(requireVerifiedEmail);

const MAX_LIBRARIES = 100;
const MAX_NAME_LENGTH = 80;

class LibraryAbort extends Error {
  constructor(public readonly status: number, public readonly reason: string, message: string) {
    super(message);
  }
}

function parseName(raw: unknown): string {
  const name = typeof raw === 'string' ? raw.trim().replace(/\s+/g, ' ') : '';
  if (!name || name.length > MAX_NAME_LENGTH) {
    throw new LibraryAbort(400, 'bad_name', `Library name must be 1 to ${MAX_NAME_LENGTH} characters.`);
  }
  return name;
}

async function ownLibrary(db: Db, libraryId: string, userId: string): Promise<{ id: string; name: string } | undefined> {
  return (await db.prepare(`SELECT id, name FROM libraries WHERE id = ? AND owner_id = ?`).get(libraryId, userId)) as
    | { id: string; name: string }
    | undefined;
}

function fail(req: AuthenticatedRequest, res: Response, action: string, err: unknown, resourceId?: string): void {
  const abort = err instanceof LibraryAbort ? err : null;
  void audit(req, {
    userId: req.user!.id,
    action,
    resourceType: 'library',
    resourceId: resourceId ?? null,
    status: abort && (abort.status === 404 || abort.status === 413) ? 'denied' : 'failure',
    details: { reason: abort?.reason ?? 'server_error' },
  });
  if (res.headersSent) return;
  if (abort) {
    res.status(abort.status).json({ error: abort.message });
    return;
  }
  console.error(`[SecureBox] ${action} failed:`, err instanceof Error ? err.message : err);
  res.status(500).json({ error: 'Library request failed.' });
}

/**
 * GET /api/libraries
 * The caller's libraries, newest activity first, with item count, size and the people the
 * filed documents were exchanged with.
 */
librariesRouter.get('/', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const db = getDatabase();
  const libraries = (await db
    .prepare(`
      SELECT l.id, l.name, l.created_at, l.updated_at,
        (SELECT COUNT(*) FROM library_items li JOIN documents d ON d.id = li.document_id
           WHERE li.library_id = l.id AND d.owner_id = l.owner_id AND ${LIVE_DOC}) AS item_count,
        (SELECT COALESCE(SUM(d.ciphertext_size), 0) FROM library_items li JOIN documents d ON d.id = li.document_id
           WHERE li.library_id = l.id AND d.owner_id = l.owner_id AND ${LIVE_DOC}) AS total_size
      FROM libraries l
      WHERE l.owner_id = ?
      ORDER BY l.updated_at DESC
    `)
    .all(userId)) as Array<{ id: string; name: string; created_at: number; updated_at: number; item_count: number; total_size: number }>;

  const people = (await db
    .prepare(`
      SELECT DISTINCT li.library_id, u.username
      FROM library_items li
      JOIN libraries l ON l.id = li.library_id
      JOIN documents d ON d.id = li.document_id
      JOIN users u ON u.id = li.counterpart_id
      WHERE l.owner_id = ? AND d.owner_id = l.owner_id AND ${LIVE_DOC}
    `)
    .all(userId)) as Array<{ library_id: string; username: string }>;

  const byLibrary = new Map<string, string[]>();
  for (const p of people) byLibrary.set(p.library_id, [...(byLibrary.get(p.library_id) ?? []), p.username]);
  res.json({
    libraries: libraries.map((l) => ({ ...l, collaborators: (byLibrary.get(l.id) ?? []).sort((a, b) => a.localeCompare(b)) })),
  });
});

/** POST /api/libraries   { name } */
librariesRouter.post('/', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  try {
    const name = parseName(req.body?.name);
    const id = generateUuid();
    const now = Date.now();
    await getDatabase().transaction(async (db) => {
      const { n } = (await db.prepare(`SELECT COUNT(*) AS n FROM libraries WHERE owner_id = ?`).get(userId)) as { n: number };
      if (n >= MAX_LIBRARIES) throw new LibraryAbort(429, 'too_many_libraries', `You can have up to ${MAX_LIBRARIES} libraries.`);
      await db.prepare(`INSERT INTO libraries (id, owner_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`).run(id, userId, name, now, now);
    });
    void audit(req, { userId, action: 'library.create', resourceType: 'library', resourceId: id, status: 'success' });
    res.status(201).json({ id, name, created_at: now, updated_at: now, item_count: 0, total_size: 0, collaborators: [] });
  } catch (err) {
    fail(req, res, 'library.create', err);
  }
});

/** PATCH /api/libraries/:id   { name } */
librariesRouter.patch('/:id', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const libraryId = String(req.params.id);
  try {
    const name = parseName(req.body?.name);
    const result = await getDatabase()
      .prepare(`UPDATE libraries SET name = ?, updated_at = ? WHERE id = ? AND owner_id = ?`)
      .run(name, Date.now(), libraryId, userId);
    if (result.changes === 0) throw new LibraryAbort(404, 'not_found', 'Library not found.');
    void audit(req, { userId, action: 'library.rename', resourceType: 'library', resourceId: libraryId, status: 'success' });
    res.json({ id: libraryId, name });
  } catch (err) {
    fail(req, res, 'library.rename', err, libraryId);
  }
});

/** DELETE /api/libraries/:id   Removes the folder only; its documents stay in the vault. */
librariesRouter.delete('/:id', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const libraryId = String(req.params.id);
  try {
    const removed = await getDatabase().transaction(async (db) => {
      if (!(await ownLibrary(db, libraryId, userId))) return false;
      await db.prepare(`DELETE FROM library_items WHERE library_id = ?`).run(libraryId);
      await db.prepare(`DELETE FROM libraries WHERE id = ?`).run(libraryId);
      return true;
    });
    if (!removed) throw new LibraryAbort(404, 'not_found', 'Library not found.');
    void audit(req, { userId, action: 'library.delete', resourceType: 'library', resourceId: libraryId, status: 'success' });
    res.json({ message: 'Library removed. Its files are still in your vault.' });
  } catch (err) {
    fail(req, res, 'library.delete', err, libraryId);
  }
});

/** GET /api/libraries/:id   The library and its documents (with the owner-wrapped keys to open them). */
librariesRouter.get('/:id', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const libraryId = String(req.params.id);
  const db = getDatabase();
  const library = (await db.prepare(`SELECT id, name, created_at, updated_at FROM libraries WHERE id = ? AND owner_id = ?`).get(libraryId, userId)) as
    | { id: string; name: string; created_at: number; updated_at: number }
    | undefined;
  if (!library) {
    res.status(404).json({ error: 'Library not found.' });
    return;
  }
  const items = await db
    .prepare(`
      SELECT d.id, d.name, d.ciphertext_size, d.plaintext_size, d.mime_type, d.format_version, d.file_count,
        d.sha256_ciphertext, d.wrapped_key_owner, d.created_at, d.updated_at,
        li.direction, li.added_at, u.username AS counterpart_username
      FROM library_items li
      JOIN documents d ON d.id = li.document_id
      LEFT JOIN users u ON u.id = li.counterpart_id
      WHERE li.library_id = ? AND d.owner_id = ? AND ${LIVE_DOC}
      ORDER BY li.added_at DESC
    `)
    .all(libraryId, userId);
  res.json({ library, items });
});

interface AddItemBody {
  documentId?: unknown;
  shareId?: unknown;
  wrappedKeyOwner?: unknown;
  removeShare?: unknown;
}

/** Copies a document's stored ciphertext to a new document id (same chunk layout). */
async function copyStoredBytes(db: Db, source: { id: string; storage_path: string; ciphertext_size: number }, targetId: string): Promise<void> {
  if (source.storage_path === DB_STORAGE) {
    await db
      .prepare(`INSERT INTO document_chunks (document_id, seq, data) SELECT ?, seq, data FROM document_chunks WHERE document_id = ?`)
      .run(targetId, source.id);
    // Every chunk must have been copied, or the new document would be unreadable.
    const { n } = (await db.prepare(`SELECT COUNT(*) AS n FROM document_chunks WHERE document_id = ?`).get(targetId)) as { n: number };
    if (Number(n) !== chunkCount(source.ciphertext_size)) throw new LibraryAbort(500, 'artifact_missing', 'The shared file is incomplete on the server.');
    return;
  }
  // Legacy document kept as a file on disk: re-store it in the database, chunk by chunk.
  for (let seq = 0; seq < chunkCount(source.ciphertext_size); seq++) {
    const chunk = await readChunk(db, source, seq);
    if (!chunk) throw new LibraryAbort(500, 'artifact_missing', 'The shared file is missing on the server.');
    await putChunk(db, targetId, seq, chunk);
  }
}

/**
 * POST /api/libraries/:id/items
 * Files a document into the library. One of:
 *  { documentId }                                   a document the caller owns
 *  { shareId }                                      a file the caller sent (their own document)
 *  { shareId, wrappedKeyOwner, removeShare? }       a file sent to the caller: copied into their
 *        storage under the document key re-wrapped with their KEK. With removeShare the incoming
 *        share is closed in the same step, so the file is not counted twice against the quota.
 * Filing the same document again (or a received file already copied) is a no-op that succeeds.
 */
librariesRouter.post('/:id/items', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const libraryId = String(req.params.id);
  const body = (req.body ?? {}) as AddItemBody;
  const now = Date.now();
  const db = getDatabase();

  try {
    if ((typeof body.documentId === 'string') === (typeof body.shareId === 'string')) {
      throw new LibraryAbort(400, 'bad_request', 'Give either a documentId or a shareId.');
    }

    let closedShareOwner: string | null = null;
    const outcome = await db.transaction(async (tx) => {
      if (!(await ownLibrary(tx, libraryId, userId))) throw new LibraryAbort(404, 'not_found', 'Library not found.');

      let documentId: string;
      let direction: 'own' | 'sent' | 'received';
      let counterpartId: string | null = null;
      let copied = false;

      if (typeof body.documentId === 'string') {
        const doc = await tx.prepare(`SELECT d.id FROM documents d WHERE d.id = ? AND d.owner_id = ? AND ${LIVE_DOC}`).get(body.documentId, userId);
        if (!doc) throw new LibraryAbort(404, 'document_not_found', 'Document not found.');
        documentId = body.documentId;
        direction = 'own';
      } else {
        const share = (await tx
          .prepare(`
            SELECT s.id, s.document_id, s.sender_id, s.recipient_id,
              CASE WHEN ${activeShare('s')} AND s.archive_id IS NULL THEN 1 ELSE 0 END AS usable,
              d.owner_id, d.name, d.ciphertext_size, d.plaintext_size, d.mime_type, d.format_version, d.file_count,
              d.storage_path, d.sha256_ciphertext
            FROM document_shares s JOIN documents d ON d.id = s.document_id
            WHERE s.id = ? AND (s.sender_id = ? OR s.recipient_id = ?) AND ${LIVE_DOC}
          `)
          .get(String(body.shareId), userId, userId)) as
          | {
              id: string;
              document_id: string;
              sender_id: string;
              recipient_id: string;
              usable: number;
              owner_id: string;
              name: string;
              ciphertext_size: number;
              plaintext_size: number;
              mime_type: string;
              format_version: number;
              file_count: number;
              storage_path: string;
              sha256_ciphertext: string;
            }
          | undefined;
        if (!share) throw new LibraryAbort(404, 'share_not_found', 'That shared file is no longer available.');

        if (share.sender_id === userId && share.owner_id === userId) {
          // A file the caller sent: file their own document, and keep it past its shares' expiry.
          documentId = share.document_id;
          direction = 'sent';
          counterpartId = share.recipient_id;
          await tx.prepare(`UPDATE documents SET share_only = 0, updated_at = ? WHERE id = ? AND share_only = 1`).run(now, documentId);
        } else if (share.recipient_id === userId) {
          direction = 'received';
          counterpartId = share.sender_id;
          // Already copied (into another library, say): reuse that copy.
          const existing = (await tx
            .prepare(`SELECT d.id FROM documents d WHERE d.owner_id = ? AND d.copied_from = ? AND ${LIVE_DOC} ORDER BY d.created_at LIMIT 1`)
            .get(userId, share.document_id)) as { id: string } | undefined;
          if (existing) {
            documentId = existing.id;
          } else {
            if (!share.usable) throw new LibraryAbort(410, 'share_inactive', 'This share has expired or was revoked, so the file can no longer be saved.');
            if (!isValidKekEnvelopePayload(body.wrappedKeyOwner)) {
              throw new LibraryAbort(400, 'invalid_envelope', 'The document key must be re-wrapped with your vault key before it can be saved.');
            }
            if (body.removeShare === true) {
              await tx.prepare(`UPDATE document_shares SET status = 'revoked', revoked_at = ? WHERE id = ?`).run(now, share.id);
              closedShareOwner = share.owner_id;
            }
            const overQuota = await quotaError(tx, userId, req.user!.storageQuotaBytes, share.ciphertext_size);
            if (overQuota) {
              throw new LibraryAbort(
                413,
                'quota_exceeded',
                body.removeShare === true
                  ? overQuota
                  : `${overQuota} Tip: choose to remove it from Shared with me while saving, so it is not counted twice.`
              );
            }
            documentId = generateUuid();
            await copyStoredBytes(tx, { id: share.document_id, storage_path: share.storage_path, ciphertext_size: share.ciphertext_size }, documentId);
            await tx
              .prepare(`
                INSERT INTO documents (
                  id, owner_id, name, ciphertext_size, plaintext_size, mime_type, format_version, file_count,
                  storage_path, sha256_ciphertext, wrapped_key_owner, created_at, updated_at, share_only, copied_from
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
              `)
              .run(
                documentId,
                userId,
                share.name,
                share.ciphertext_size,
                share.plaintext_size,
                share.mime_type,
                share.format_version,
                share.file_count,
                DB_STORAGE,
                share.sha256_ciphertext,
                body.wrappedKeyOwner as string,
                now,
                now,
                share.document_id
              );
            copied = true;
          }
        } else {
          throw new LibraryAbort(404, 'share_not_found', 'That shared file is no longer available.');
        }
      }

      const inserted = await tx
        .prepare(`INSERT OR IGNORE INTO library_items (library_id, document_id, direction, counterpart_id, added_at) VALUES (?, ?, ?, ?, ?)`)
        .run(libraryId, documentId, direction, counterpartId, now);
      await tx.prepare(`UPDATE libraries SET updated_at = ? WHERE id = ?`).run(now, libraryId);
      return { documentId, direction, copied, alreadyFiled: inserted.changes === 0 };
    });

    // Same clean-up as removing a file from "Shared with me": a send-only upload with no share left goes.
    if (closedShareOwner) {
      try {
        await purgeSharedFiles(now, closedShareOwner);
      } catch (err) {
        console.error('[SecureBox] Post-save cleanup failed:', err instanceof Error ? err.message : err);
      }
    }

    void audit(req, {
      userId,
      action: 'library.add_item',
      resourceType: 'library',
      resourceId: libraryId,
      status: 'success',
      details: { documentId: outcome.documentId, direction: outcome.direction, copied: outcome.copied, shareClosed: Boolean(closedShareOwner) },
    });
    res.status(outcome.alreadyFiled ? 200 : 201).json(outcome);
  } catch (err) {
    fail(req, res, 'library.add_item', err, libraryId);
  }
});

/** DELETE /api/libraries/:id/items/:documentId   Takes a document out of the library (it stays in the vault). */
librariesRouter.delete('/:id/items/:documentId', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const libraryId = String(req.params.id);
  const documentId = String(req.params.documentId);
  try {
    const removed = await getDatabase().transaction(async (db) => {
      if (!(await ownLibrary(db, libraryId, userId))) return 0;
      const { changes } = await db.prepare(`DELETE FROM library_items WHERE library_id = ? AND document_id = ?`).run(libraryId, documentId);
      if (changes) await db.prepare(`UPDATE libraries SET updated_at = ? WHERE id = ?`).run(Date.now(), libraryId);
      return changes;
    });
    if (!removed) throw new LibraryAbort(404, 'not_found', 'That file is not in this library.');
    void audit(req, { userId, action: 'library.remove_item', resourceType: 'library', resourceId: libraryId, status: 'success', details: { documentId } });
    res.json({ message: 'Removed from the library. The file is still in your vault.' });
  } catch (err) {
    fail(req, res, 'library.remove_item', err, libraryId);
  }
});
