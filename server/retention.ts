import { getDatabase, type Db } from './db.js';
import { generateUuid } from './crypto.js';
import { deleteChunks, deleteStoredBytes } from './blobstore.js';

/**
 * Retention: nothing a signed-in session (or someone who took over the account) does destroys
 * data at once.
 *  - Deleting a document hides it (`deleted_at`); it can be restored for RETENTION_MS.
 *  - Any operation that overwrites vault key material first snapshots what it replaces into
 *    `vault_archives` ("restore points"). A vault reset also moves the documents and incoming
 *    shares into the archive (`archive_id`).
 *  - Restoring swaps: the current state of the same fields becomes a new restore point, so a
 *    restore never loses anything either.
 *  - After RETENTION_MS everything hidden is purged for good by `purgeExpired`.
 * Restoring brings back ciphertext and wrapped keys only; reading them still needs the vault key.
 *
 * Sharing on free storage: a share expires SHARE_TTL_MS after it is sent, and a document that was
 * uploaded only to be sent (`share_only`) is removed once it has no active share left.
 */
export const RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

const DAY_MS = 24 * 60 * 60 * 1000;

/** How long a share stays readable by its recipient (SHARE_TTL_DAYS, default 7). */
export function shareTtlMs(): number {
  const days = Number(process.env.SHARE_TTL_DAYS);
  return (Number.isFinite(days) && days > 0 ? days : 7) * DAY_MS;
}

/** Storage quota for new accounts (USER_STORAGE_QUOTA_BYTES, default 25 MB). Existing accounts keep theirs. */
export function defaultQuotaBytes(): number {
  const n = Number(process.env.USER_STORAGE_QUOTA_BYTES);
  return Number.isSafeInteger(n) && n > 0 ? n : 25 * 1024 * 1024;
}

/** A share-only upload gets this long to receive its first share before it counts as orphaned. */
export const SHARE_ONLY_GRACE_MS = 60 * 60 * 1000;

/** Chunked uploads not completed within this window are discarded. */
export const STALE_UPLOAD_MS = DAY_MS;

/** SQL condition for a document that is part of the visible vault (alias `d`). */
export const LIVE_DOC = `d.deleted_at IS NULL AND d.archive_id IS NULL`;

/** Current time in epoch milliseconds, evaluated by SQLite. */
const NOW_MS_SQL = `(CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER))`; // ms precision

/** SQL condition for a share its recipient can currently use (alias defaults to `s`). */
export function activeShare(alias = 's'): string {
  return `${alias}.status = 'active' AND (${alias}.expires_at IS NULL OR ${alias}.expires_at > ${NOW_MS_SQL})`;
}

/**
 * Most restore points one account may hold at once. Beyond this, operations that would create one
 * are refused (never: older ones dropped, which would let an attacker flush the real one).
 */
export const MAX_RESTORE_POINTS = 100;

export type ArchiveReason = 'vault_reset' | 'rekey' | 'vault_key_resealed' | 'recovery_kit_replaced' | 'restore';
export type SnapshotField = 'wrap' | 'kit' | 'keys' | 'docKeys';

type Row = Record<string, unknown>;
interface Snapshot {
  wrap?: string | null;
  kit?: Row | null;
  keys?: { keypair: Row | null; history: Row[] };
  docKeys?: Record<string, string>;
  /** True if documents and incoming shares were moved into this archive (vault reset). */
  vault?: boolean;
}

export class RetentionError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
  }
}

async function insertRow(db: Db, table: 'recovery_kits' | 'user_keypairs' | 'user_keypair_history', row: Row): Promise<void> {
  const cols = Object.keys(row);
  if (!cols.every((c) => /^[a-z_]+$/.test(c))) throw new Error('Invalid snapshot row.');
  await db
    .prepare(`INSERT INTO ${table} (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`)
    .run(...cols.map((c) => row[c] as string | number | null));
}

async function capture(db: Db, userId: string, fields: SnapshotField[]): Promise<Snapshot> {
  const snap: Snapshot = {};
  if (fields.includes('wrap')) {
    snap.wrap = ((await db.prepare(`SELECT vault_key_wrap FROM users WHERE id = ?`).get(userId)) as { vault_key_wrap: string | null }).vault_key_wrap;
  }
  if (fields.includes('kit')) {
    snap.kit = ((await db.prepare(`SELECT * FROM recovery_kits WHERE user_id = ?`).get(userId)) as Row | undefined) ?? null;
  }
  if (fields.includes('keys')) {
    snap.keys = {
      keypair: ((await db.prepare(`SELECT * FROM user_keypairs WHERE user_id = ?`).get(userId)) as Row | undefined) ?? null,
      history: (await db.prepare(`SELECT * FROM user_keypair_history WHERE user_id = ?`).all(userId)) as Row[],
    };
  }
  if (fields.includes('docKeys')) {
    const rows = (await db.prepare(`SELECT id, wrapped_key_owner FROM documents WHERE owner_id = ? AND archive_id IS NULL`).all(userId)) as Array<{
      id: string;
      wrapped_key_owner: string;
    }>;
    snap.docKeys = Object.fromEntries(rows.map((r) => [r.id, r.wrapped_key_owner]));
  }
  return snap;
}

async function apply(db: Db, userId: string, snap: Snapshot, now: number): Promise<void> {
  if ('wrap' in snap) {
    await db.prepare(`UPDATE users SET vault_key_wrap = ?, updated_at = ? WHERE id = ?`).run(snap.wrap ?? null, now, userId);
  }
  if ('kit' in snap) {
    await db.prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId);
    if (snap.kit) await insertRow(db, 'recovery_kits', { ...snap.kit, user_id: userId });
  }
  if (snap.keys) {
    await db.prepare(`DELETE FROM user_keypair_history WHERE user_id = ?`).run(userId);
    await db.prepare(`DELETE FROM user_keypairs WHERE user_id = ?`).run(userId);
    if (snap.keys.keypair) await insertRow(db, 'user_keypairs', { ...snap.keys.keypair, user_id: userId });
    for (const h of snap.keys.history) await insertRow(db, 'user_keypair_history', { ...h, user_id: userId });
  }
  if (snap.docKeys) {
    const upd = db.prepare(`UPDATE documents SET wrapped_key_owner = ?, updated_at = ? WHERE id = ? AND owner_id = ?`);
    for (const [id, wrapped] of Object.entries(snap.docKeys)) await upd.run(wrapped, now, id, userId);
  }
}

/**
 * Saves the current value of `fields` as a restore point. With `vault`, also moves every document
 * (live or recently deleted) and incoming share into it. Call inside the transaction that then
 * overwrites those fields, passing that transaction's handle. Returns the archive id.
 */
export async function createArchive(
  db: Db,
  userId: string,
  reason: ArchiveReason,
  fields: SnapshotField[],
  opts: { vault?: boolean; now?: number; swap?: boolean } = {}
): Promise<string> {
  const now = opts.now ?? Date.now();
  // A restore swaps one point for another, so it never grows the count.
  if (!opts.swap) {
    const { n } = (await db.prepare(`SELECT COUNT(*) AS n FROM vault_archives WHERE user_id = ? AND purge_at > ?`).get(userId, now)) as { n: number };
    if (n >= MAX_RESTORE_POINTS) throw new RetentionError(429, 'Too many security changes in the last 7 days. Try again later.');
  }
  const id = generateUuid();
  const snap = await capture(db, userId, fields);
  let documentCount = 0;
  if (opts.vault) {
    snap.vault = true;
    documentCount = (await db.prepare(`UPDATE documents SET archive_id = ? WHERE owner_id = ? AND archive_id IS NULL`).run(id, userId)).changes;
    await db.prepare(`UPDATE document_shares SET archive_id = ? WHERE recipient_id = ? AND archive_id IS NULL`).run(id, userId);
  }
  await db
    .prepare(`INSERT INTO vault_archives (id, user_id, reason, snapshot, document_count, created_at, purge_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
    .run(id, userId, reason, JSON.stringify(snap), documentCount, now, now + RETENTION_MS);
  return id;
}

/** True if the visible vault holds anything: documents (incl. recently deleted) or incoming shares. */
async function vaultHasContent(db: Db, userId: string): Promise<boolean> {
  return (
    !!(await db.prepare(`SELECT 1 FROM documents WHERE owner_id = ? AND archive_id IS NULL LIMIT 1`).get(userId)) ||
    !!(await db.prepare(`SELECT 1 FROM document_shares s WHERE s.recipient_id = ? AND s.archive_id IS NULL AND ${activeShare('s')} LIMIT 1`).get(userId))
  );
}

export interface ArchiveSummary {
  id: string;
  reason: ArchiveReason;
  documentCount: number;
  createdAt: number;
  purgeAt: number;
}

export async function listArchives(userId: string, now = Date.now()): Promise<ArchiveSummary[]> {
  const rows = (await getDatabase()
    .prepare(`SELECT id, reason, document_count, created_at, purge_at FROM vault_archives WHERE user_id = ? AND purge_at > ? ORDER BY created_at DESC`)
    .all(userId, now)) as Array<{ id: string; reason: ArchiveReason; document_count: number; created_at: number; purge_at: number }>;
  return rows.map((a) => ({ id: a.id, reason: a.reason, documentCount: a.document_count, createdAt: a.created_at, purgeAt: a.purge_at }));
}

/**
 * Restores a restore point by swapping it with the current state of the same fields (which is
 * kept as a new restore point). Atomic. Returns the new restore point's id, if one was needed.
 */
export async function restoreArchive(userId: string, archiveId: string, now = Date.now()): Promise<{ restoredDocuments: number; replacedBy: string | null }> {
  return getDatabase().transaction(async (db) => {
    const row = (await db.prepare(`SELECT snapshot, document_count FROM vault_archives WHERE id = ? AND user_id = ? AND purge_at > ?`).get(archiveId, userId, now)) as
      | { snapshot: string; document_count: number }
      | undefined;
    if (!row) throw new RetentionError(404, 'This restore point no longer exists.');
    const snap = JSON.parse(row.snapshot) as Snapshot;
    const fields = (['wrap', 'kit', 'keys', 'docKeys'] as const).filter((f) => f in snap);

    // Keep what is being replaced. An empty vault left by "start over" is not worth keeping.
    const keepCurrent = !snap.vault || (await vaultHasContent(db, userId));
    const replacedBy = keepCurrent
      ? await createArchive(db, userId, 'restore', fields.filter((f) => f !== 'docKeys' || !snap.vault), { vault: snap.vault, now, swap: true })
      : null;
    if (snap.vault && !keepCurrent) {
      // The discarded empty vault may still have received shares (wrapped to its now-gone key).
      await db.prepare(`DELETE FROM document_shares WHERE recipient_id = ? AND archive_id IS NULL`).run(userId);
    }

    await apply(db, userId, snap, now);
    let restoredDocuments = 0;
    if (snap.vault) {
      restoredDocuments = (await db.prepare(`UPDATE documents SET archive_id = NULL WHERE archive_id = ? AND owner_id = ?`).run(archiveId, userId)).changes;
      await db.prepare(`UPDATE document_shares SET archive_id = NULL WHERE archive_id = ? AND recipient_id = ?`).run(archiveId, userId);
    }
    await db.prepare(`DELETE FROM vault_archives WHERE id = ?`).run(archiveId);
    return { restoredDocuments, replacedBy };
  });
}

/** Bytes held by documents that are hidden (recently deleted or archived). */
export async function hiddenBytes(db: Db, userId: string): Promise<number> {
  return (
    (await db
      .prepare(`SELECT COALESCE(SUM(ciphertext_size), 0) AS n FROM documents WHERE owner_id = ? AND (deleted_at IS NOT NULL OR archive_id IS NOT NULL)`)
      .get(userId)) as { n: number }
  ).n;
}

/** Bytes of the user's own live documents (vault files and files uploaded to send). */
export async function liveBytes(db: Db, userId: string): Promise<number> {
  return ((await db.prepare(`SELECT COALESCE(SUM(ciphertext_size), 0) AS n FROM documents d WHERE d.owner_id = ? AND ${LIVE_DOC}`).get(userId)) as { n: number }).n;
}

/**
 * Bytes of other people's files currently shared with the user. A file received through an active
 * share uses the recipient's storage too, until the share is revoked (by either side) or expires;
 * each file counts once however many times it was shared.
 */
export async function receivedBytes(db: Db, userId: string): Promise<number> {
  return (
    (await db
      .prepare(
        `SELECT COALESCE(SUM(d.ciphertext_size), 0) AS n FROM documents d
         WHERE d.owner_id != ? AND ${LIVE_DOC}
           AND EXISTS (
             SELECT 1 FROM document_shares s
             WHERE s.document_id = d.id AND s.recipient_id = ? AND s.archive_id IS NULL AND ${activeShare('s')}
           )`
      )
      .get(userId, userId)) as { n: number }
  ).n;
}

/** Storage the user is consuming: their own live files plus files actively shared with them. */
export async function usedBytes(db: Db, userId: string): Promise<number> {
  return (await liveBytes(db, userId)) + (await receivedBytes(db, userId));
}

/**
 * Upload check. Used storage counts the user's own live files and files actively shared with them.
 * Hidden documents do not count toward the quota, but used + hidden storage is capped at twice the
 * quota, so deleting cannot be used to fill the disk. (There is deliberately no "delete forever
 * now": that would let a hijacked session destroy data immediately.)
 */
export async function quotaError(db: Db, userId: string, quotaBytes: number, addBytes: number): Promise<string | null> {
  const live = await usedBytes(db, userId);
  if (live + addBytes > quotaBytes) return 'Storage quota exceeded. Please free up space before uploading.';
  if (live + (await hiddenBytes(db, userId)) + addBytes > 2 * quotaBytes) {
    return 'Recently deleted files are using the rest of your space. They are removed for good within 7 days of deletion.';
  }
  return null;
}

/** Permanently deletes documents (bytes, shares, row). Explicit, so it never relies on FK cascades. */
async function hardDeleteDocuments(db: Db, docs: Array<{ id: string; storage_path: string }>): Promise<void> {
  for (const doc of docs) {
    await db.prepare(`DELETE FROM library_items WHERE document_id = ?`).run(doc.id);
    await db.prepare(`DELETE FROM document_shares WHERE document_id = ?`).run(doc.id);
    await db.prepare(`DELETE FROM documents WHERE id = ?`).run(doc.id);
  }
}

/** Permanently removes everything past retention. Safe to run at any time; returns what it removed. */
export async function purgeExpired(now = Date.now()): Promise<{ documents: number; archives: number }> {
  const db = getDatabase();
  const cutoff = now - RETENTION_MS;
  let docs: Array<{ id: string; storage_path: string }> = [];
  let archives = 0;
  await db.transaction(async (tx) => {
    const expired = (await tx.prepare(`SELECT id FROM vault_archives WHERE purge_at <= ?`).all(now)) as Array<{ id: string }>;
    archives = expired.length;
    docs = (await tx
      .prepare(
        `SELECT id, storage_path FROM documents WHERE (deleted_at IS NOT NULL AND deleted_at <= ?) OR archive_id IN (SELECT id FROM vault_archives WHERE purge_at <= ?)`
      )
      .all(cutoff, now)) as Array<{ id: string; storage_path: string }>;
    await hardDeleteDocuments(tx, docs);
    await tx.prepare(`DELETE FROM document_shares WHERE archive_id IN (SELECT id FROM vault_archives WHERE purge_at <= ?)`).run(now);
    await tx.prepare(`DELETE FROM vault_archives WHERE purge_at <= ?`).run(now);
  });
  // Bytes go after the commit; leftover chunks or files are unreadable and unreferenced.
  for (const doc of docs) await deleteStoredBytes(db, doc);
  return { documents: docs.length, archives };
}

/**
 * Frees storage used for sending: marks expired shares, then permanently deletes share-only
 * documents that have no usable share left. A file whose shares were all revoked or have expired
 * goes at once; a file that was never shared gets SHARE_ONLY_GRACE_MS first, because the share is
 * created by a separate request right after the upload. Only share-only documents are touched:
 * vault files and "Recently deleted" keep their retention window.
 *
 * With `userId` the sweep is limited to files that user sent or was sent (run on revoke and on
 * vault refresh by either side, so both storage meters are right immediately); without it, every
 * user's (periodic maintenance). Either way it only removes files no one can use any more.
 */
export async function purgeSharedFiles(
  now = Date.now(),
  userId?: string
): Promise<{ expiredShares: number; documents: number }> {
  const db = getDatabase();
  const scoped = userId !== undefined;
  const expiredShares = (
    await db
      .prepare(
        `UPDATE document_shares SET status = 'expired'
         WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?${scoped ? ' AND (sender_id = ? OR recipient_id = ?)' : ''}`
      )
      .run(...(scoped ? [now, userId, userId] : [now]))
  ).changes;
  let docs: Array<{ id: string; storage_path: string }> = [];
  await db.transaction(async (tx) => {
    docs = (await tx
      .prepare(
        `SELECT d.id, d.storage_path FROM documents d
         WHERE d.share_only = 1${
           scoped ? ' AND (d.owner_id = ? OR EXISTS (SELECT 1 FROM document_shares r WHERE r.document_id = d.id AND r.recipient_id = ?))' : ''
         }
           AND NOT EXISTS (
             SELECT 1 FROM document_shares s
             WHERE s.document_id = d.id AND s.archive_id IS NULL AND s.status = 'active' AND (s.expires_at IS NULL OR s.expires_at > ?)
           )
           AND (
             d.created_at <= ?
             OR EXISTS (SELECT 1 FROM document_shares s WHERE s.document_id = d.id)
           )`
      )
      .all(...(scoped ? [userId, userId] : []), now, now - SHARE_ONLY_GRACE_MS)) as Array<{ id: string; storage_path: string }>;
    await hardDeleteDocuments(tx, docs);
  });
  for (const doc of docs) await deleteStoredBytes(db, doc);
  return { expiredShares, documents: docs.length };
}

/** Discards chunked uploads that were never completed. */
export async function purgeStaleUploads(now = Date.now()): Promise<number> {
  const db = getDatabase();
  const stale = (await db.prepare(`SELECT id FROM pending_uploads WHERE created_at <= ?`).all(now - STALE_UPLOAD_MS)) as Array<{ id: string }>;
  for (const { id } of stale) {
    await db.prepare(`DELETE FROM pending_uploads WHERE id = ?`).run(id);
    // Only delete chunks that no completed document owns.
    if (!(await db.prepare(`SELECT 1 FROM documents WHERE id = ?`).get(id))) await deleteChunks(db, id);
  }
  return stale.length;
}

/** Everything periodic: run by the hourly sweeper (Docker) or the daily cron (Vercel). */
export async function runMaintenance(now = Date.now()): Promise<Record<string, number>> {
  const purged = await purgeExpired(now);
  const shared = await purgeSharedFiles(now);
  const uploads = await purgeStaleUploads(now);
  const db = getDatabase();
  const rateLimits = (await db.prepare(`DELETE FROM rate_limits WHERE reset_at <= ?`).run(now)).changes;
  const sessions = (await db.prepare(`DELETE FROM sessions WHERE expires_at <= ?`).run(now)).changes;
  return {
    documents: purged.documents,
    archives: purged.archives,
    expiredShares: shared.expiredShares,
    sharedFilesRemoved: shared.documents,
    staleUploads: uploads,
    rateLimits,
    sessions,
  };
}

/** Runs maintenance now and then hourly. The timer does not keep the process alive. */
export function startRetentionSweeper(intervalMs = 60 * 60 * 1000): () => void {
  const run = () => {
    runMaintenance().catch((err) => {
      console.error('[retention] maintenance failed:', err instanceof Error ? err.message : err);
    });
  };
  run();
  const timer = setInterval(run, intervalMs);
  timer.unref();
  return () => clearInterval(timer);
}
