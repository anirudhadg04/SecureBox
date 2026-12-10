import type Database from 'better-sqlite3';
import fs from 'fs';
import { getDatabase } from './db';
import { generateUuid } from './crypto';
import { resolveStoragePath } from './storage';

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
 */
export const RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

/** SQL condition for a document that is part of the visible vault (alias `d`). */
export const LIVE_DOC = `d.deleted_at IS NULL AND d.archive_id IS NULL`;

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

function insertRow(db: Database.Database, table: 'recovery_kits' | 'user_keypairs' | 'user_keypair_history', row: Row): void {
  const cols = Object.keys(row);
  if (!cols.every((c) => /^[a-z_]+$/.test(c))) throw new Error('Invalid snapshot row.');
  db.prepare(`INSERT INTO ${table} (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`).run(...cols.map((c) => row[c]));
}

function capture(db: Database.Database, userId: string, fields: SnapshotField[]): Snapshot {
  const snap: Snapshot = {};
  if (fields.includes('wrap')) {
    snap.wrap = (db.prepare(`SELECT vault_key_wrap FROM users WHERE id = ?`).get(userId) as { vault_key_wrap: string | null }).vault_key_wrap;
  }
  if (fields.includes('kit')) {
    snap.kit = (db.prepare(`SELECT * FROM recovery_kits WHERE user_id = ?`).get(userId) as Row | undefined) ?? null;
  }
  if (fields.includes('keys')) {
    snap.keys = {
      keypair: (db.prepare(`SELECT * FROM user_keypairs WHERE user_id = ?`).get(userId) as Row | undefined) ?? null,
      history: db.prepare(`SELECT * FROM user_keypair_history WHERE user_id = ?`).all(userId) as Row[],
    };
  }
  if (fields.includes('docKeys')) {
    const rows = db.prepare(`SELECT id, wrapped_key_owner FROM documents WHERE owner_id = ? AND archive_id IS NULL`).all(userId) as Array<{ id: string; wrapped_key_owner: string }>;
    snap.docKeys = Object.fromEntries(rows.map((r) => [r.id, r.wrapped_key_owner]));
  }
  return snap;
}

function apply(db: Database.Database, userId: string, snap: Snapshot, now: number): void {
  if ('wrap' in snap) {
    db.prepare(`UPDATE users SET vault_key_wrap = ?, updated_at = ? WHERE id = ?`).run(snap.wrap ?? null, now, userId);
  }
  if ('kit' in snap) {
    db.prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId);
    if (snap.kit) insertRow(db, 'recovery_kits', { ...snap.kit, user_id: userId });
  }
  if (snap.keys) {
    db.prepare(`DELETE FROM user_keypair_history WHERE user_id = ?`).run(userId);
    db.prepare(`DELETE FROM user_keypairs WHERE user_id = ?`).run(userId);
    if (snap.keys.keypair) insertRow(db, 'user_keypairs', { ...snap.keys.keypair, user_id: userId });
    for (const h of snap.keys.history) insertRow(db, 'user_keypair_history', { ...h, user_id: userId });
  }
  if (snap.docKeys) {
    const upd = db.prepare(`UPDATE documents SET wrapped_key_owner = ?, updated_at = ? WHERE id = ? AND owner_id = ?`);
    for (const [id, wrapped] of Object.entries(snap.docKeys)) upd.run(wrapped, now, id, userId);
  }
}

/**
 * Saves the current value of `fields` as a restore point. With `vault`, also moves every document
 * (live or recently deleted) and incoming share into it. Call inside the transaction that then
 * overwrites those fields. Returns the archive id.
 */
export function createArchive(
  db: Database.Database,
  userId: string,
  reason: ArchiveReason,
  fields: SnapshotField[],
  opts: { vault?: boolean; now?: number; swap?: boolean } = {}
): string {
  const now = opts.now ?? Date.now();
  // A restore swaps one point for another, so it never grows the count.
  if (!opts.swap) {
    const { n } = db.prepare(`SELECT COUNT(*) AS n FROM vault_archives WHERE user_id = ? AND purge_at > ?`).get(userId, now) as { n: number };
    if (n >= MAX_RESTORE_POINTS) throw new RetentionError(429, 'Too many security changes in the last 7 days. Try again later.');
  }
  const id = generateUuid();
  const snap = capture(db, userId, fields);
  let documentCount = 0;
  if (opts.vault) {
    snap.vault = true;
    documentCount = db.prepare(`UPDATE documents SET archive_id = ? WHERE owner_id = ? AND archive_id IS NULL`).run(id, userId).changes;
    db.prepare(`UPDATE document_shares SET archive_id = ? WHERE recipient_id = ? AND archive_id IS NULL`).run(id, userId);
  }
  db.prepare(
    `INSERT INTO vault_archives (id, user_id, reason, snapshot, document_count, created_at, purge_at) VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(id, userId, reason, JSON.stringify(snap), documentCount, now, now + RETENTION_MS);
  return id;
}

/** True if the visible vault holds anything: documents (incl. recently deleted) or incoming shares. */
function vaultHasContent(db: Database.Database, userId: string): boolean {
  return (
    !!db.prepare(`SELECT 1 FROM documents WHERE owner_id = ? AND archive_id IS NULL LIMIT 1`).get(userId) ||
    !!db.prepare(`SELECT 1 FROM document_shares WHERE recipient_id = ? AND archive_id IS NULL AND status = 'active' LIMIT 1`).get(userId)
  );
}

export interface ArchiveSummary {
  id: string;
  reason: ArchiveReason;
  documentCount: number;
  createdAt: number;
  purgeAt: number;
}

export function listArchives(userId: string, now = Date.now()): ArchiveSummary[] {
  return (
    getDatabase()
      .prepare(`SELECT id, reason, document_count, created_at, purge_at FROM vault_archives WHERE user_id = ? AND purge_at > ? ORDER BY created_at DESC`)
      .all(userId, now) as Array<{ id: string; reason: ArchiveReason; document_count: number; created_at: number; purge_at: number }>
  ).map((a) => ({ id: a.id, reason: a.reason, documentCount: a.document_count, createdAt: a.created_at, purgeAt: a.purge_at }));
}

/**
 * Restores a restore point by swapping it with the current state of the same fields (which is
 * kept as a new restore point). Atomic. Returns the new restore point's id, if one was needed.
 */
export function restoreArchive(userId: string, archiveId: string, now = Date.now()): { restoredDocuments: number; replacedBy: string | null } {
  const db = getDatabase();
  return db.transaction(() => {
    const row = db.prepare(`SELECT snapshot, document_count FROM vault_archives WHERE id = ? AND user_id = ? AND purge_at > ?`).get(archiveId, userId, now) as
      | { snapshot: string; document_count: number }
      | undefined;
    if (!row) throw new RetentionError(404, 'This restore point no longer exists.');
    const snap = JSON.parse(row.snapshot) as Snapshot;
    const fields = (['wrap', 'kit', 'keys', 'docKeys'] as const).filter((f) => f in snap);

    // Keep what is being replaced. An empty vault left by "start over" is not worth keeping.
    const keepCurrent = !snap.vault || vaultHasContent(db, userId);
    const replacedBy = keepCurrent ? createArchive(db, userId, 'restore', fields.filter((f) => f !== 'docKeys' || !snap.vault), { vault: snap.vault, now, swap: true }) : null;
    if (snap.vault && !keepCurrent) {
      // The discarded empty vault may still have received shares (wrapped to its now-gone key).
      db.prepare(`DELETE FROM document_shares WHERE recipient_id = ? AND archive_id IS NULL`).run(userId);
    }

    apply(db, userId, snap, now);
    let restoredDocuments = 0;
    if (snap.vault) {
      restoredDocuments = db.prepare(`UPDATE documents SET archive_id = NULL WHERE archive_id = ? AND owner_id = ?`).run(archiveId, userId).changes;
      db.prepare(`UPDATE document_shares SET archive_id = NULL WHERE archive_id = ? AND recipient_id = ?`).run(archiveId, userId);
    }
    db.prepare(`DELETE FROM vault_archives WHERE id = ?`).run(archiveId);
    return { restoredDocuments, replacedBy };
  })();
}

/** Bytes held by documents that are hidden (recently deleted or archived). */
export function hiddenBytes(db: Database.Database, userId: string): number {
  return (
    db.prepare(`SELECT COALESCE(SUM(ciphertext_size), 0) AS n FROM documents WHERE owner_id = ? AND (deleted_at IS NOT NULL OR archive_id IS NOT NULL)`).get(userId) as {
      n: number;
    }
  ).n;
}

export function liveBytes(db: Database.Database, userId: string): number {
  return (db.prepare(`SELECT COALESCE(SUM(ciphertext_size), 0) AS n FROM documents d WHERE d.owner_id = ? AND ${LIVE_DOC}`).get(userId) as { n: number }).n;
}

/**
 * Upload check. Hidden documents do not count toward the quota, but live + hidden storage is
 * capped at twice the quota, so deleting cannot be used to fill the disk. (There is deliberately
 * no "delete forever now": that would let a hijacked session destroy data immediately.)
 */
export function quotaError(db: Database.Database, userId: string, quotaBytes: number, addBytes: number): string | null {
  const live = liveBytes(db, userId);
  if (live + addBytes > quotaBytes) return 'Storage quota exceeded. Please free up space before uploading.';
  if (live + hiddenBytes(db, userId) + addBytes > 2 * quotaBytes) {
    return 'Recently deleted files are using the rest of your space. They are removed for good within 7 days of deletion.';
  }
  return null;
}

/** Permanently removes everything past retention. Safe to run at any time; returns what it removed. */
export function purgeExpired(now = Date.now()): { documents: number; archives: number } {
  const db = getDatabase();
  const cutoff = now - RETENTION_MS;
  let paths: string[] = [];
  let archives = 0;
  db.transaction(() => {
    const expired = db.prepare(`SELECT id FROM vault_archives WHERE purge_at <= ?`).all(now) as Array<{ id: string }>;
    archives = expired.length;
    const docs = db
      .prepare(
        `SELECT storage_path FROM documents WHERE (deleted_at IS NOT NULL AND deleted_at <= ?) OR archive_id IN (SELECT id FROM vault_archives WHERE purge_at <= ?)`
      )
      .all(cutoff, now) as Array<{ storage_path: string }>;
    paths = docs.map((d) => d.storage_path);
    // Shares on purged documents go with them (ON DELETE CASCADE).
    db.prepare(`DELETE FROM documents WHERE (deleted_at IS NOT NULL AND deleted_at <= ?) OR archive_id IN (SELECT id FROM vault_archives WHERE purge_at <= ?)`).run(cutoff, now);
    db.prepare(`DELETE FROM document_shares WHERE archive_id IN (SELECT id FROM vault_archives WHERE purge_at <= ?)`).run(now);
    db.prepare(`DELETE FROM vault_archives WHERE purge_at <= ?`).run(now);
  })();
  // Files go after the commit; a leftover file is unreadable and unreferenced.
  for (const p of paths) {
    try {
      fs.unlinkSync(resolveStoragePath(p));
    } catch {
      // Already gone.
    }
  }
  return { documents: paths.length, archives };
}

/** Runs purgeExpired now and then hourly. The timer does not keep the process alive. */
export function startRetentionSweeper(intervalMs = 60 * 60 * 1000): () => void {
  const run = () => {
    try {
      purgeExpired();
    } catch (err) {
      console.error('[retention] purge failed:', err instanceof Error ? err.message : err);
    }
  };
  run();
  const timer = setInterval(run, intervalMs);
  timer.unref();
  return () => clearInterval(timer);
}
