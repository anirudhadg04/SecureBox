import { createClient, type Client, type InValue, type ResultSet, type Transaction } from '@libsql/client';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

/**
 * Database access over libSQL, one API for every deployment:
 *  - local file (dev, tests, Docker):  DATABASE_URL=file:./data/securebox.db  (or DATABASE_PATH)
 *  - Turso (Vercel, serverless):        DATABASE_URL=libsql://<db>.turso.io + DATABASE_AUTH_TOKEN
 *
 * The surface mirrors better-sqlite3 (`prepare(sql).get/all/run`, `exec`, `transaction`) but every
 * call is async. A transaction callback receives its own `Db` and must use it for every statement
 * inside the transaction (including helpers it calls), never the outer handle.
 */

export type SqlArg = string | number | bigint | boolean | null | undefined | Uint8Array | ArrayBuffer;

export interface RunResult {
  changes: number;
  lastInsertRowid: bigint | undefined;
}

export interface Statement {
  // `any` on purpose: callers narrow rows with `as`, exactly as they did with better-sqlite3.
  get(...args: SqlArg[]): Promise<any>;
  all(...args: SqlArg[]): Promise<any[]>;
  run(...args: SqlArg[]): Promise<RunResult>;
}

export interface Db {
  prepare(sql: string): Statement;
  exec(sql: string): Promise<void>;
  transaction<T>(fn: (tx: Db) => Promise<T>): Promise<T>;
  /** True for a local SQLite file or :memory:, false for a remote libSQL/Turso database. */
  readonly isLocal: boolean;
}

type Executor = (sql: string, args: InValue[]) => Promise<ResultSet>;

/** Realm-safe (a test DOM environment brings its own ArrayBuffer global). */
const isArrayBuffer = (v: unknown): v is ArrayBuffer => Object.prototype.toString.call(v) === '[object ArrayBuffer]';

/**
 * Binary arguments as this realm's Uint8Array. The libSQL network client recognises BLOBs with
 * `instanceof Uint8Array`; a typed array from another realm (Node's Buffer under a test DOM) would
 * otherwise be sent as text. Copies only in that cross-realm case.
 */
function toBlobArg(a: unknown): unknown {
  if (a instanceof Uint8Array) return a;
  if (isArrayBuffer(a)) return new Uint8Array(a);
  if (ArrayBuffer.isView(a) || Object.prototype.toString.call(a) === '[object Uint8Array]') {
    const view = a as ArrayBufferView;
    return Uint8Array.from(new Uint8Array(view.buffer as ArrayBuffer, view.byteOffset, view.byteLength) as unknown as ArrayLike<number>);
  }
  return a;
}

function toArgs(args: SqlArg[]): InValue[] {
  return args.map((a) => (a === undefined ? null : toBlobArg(a))) as InValue[];
}

/** Plain objects (column name -> value), BLOBs as Buffer: what better-sqlite3 used to return. */
function toRows(rs: ResultSet): Record<string, unknown>[] {
  return rs.rows.map((row) => {
    const out: Record<string, unknown> = {};
    rs.columns.forEach((col, i) => {
      const v = row[i];
      out[col] = isArrayBuffer(v) ? Buffer.from(v) : v;
    });
    return out;
  });
}

function makeStatement(exec: Executor, sql: string): Statement {
  return {
    async get(...args) {
      return toRows(await exec(sql, toArgs(args)))[0];
    },
    async all(...args) {
      return toRows(await exec(sql, toArgs(args)));
    },
    async run(...args) {
      const rs = await exec(sql, toArgs(args));
      return { changes: rs.rowsAffected, lastInsertRowid: rs.lastInsertRowid };
    },
  };
}

/** Network/transport failure codes (Node, undici, libSQL Hrana) that say nothing about the SQL. */
const TRANSIENT_CODES = new Set([
  'ECONNRESET', 'ECONNREFUSED', 'ECONNABORTED', 'ETIMEDOUT', 'EPIPE', 'ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH',
  'UND_ERR_SOCKET', 'UND_ERR_CLOSED', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT',
  'HRANA_CLOSED_ERROR', 'HRANA_WEBSOCKET_ERROR',
]);
const TRANSIENT_HTTP_STATUS = new Set([408, 425, 429, 500, 502, 503, 504]);
const TRANSIENT_MESSAGE = /fetch failed|socket hang up|other side closed|stream (?:not found|expired|is closed)|stored sql reference is invalid|baton/i;

/**
 * True when a remote (Turso) call failed for a transport reason (stale keep-alive socket after a
 * serverless freeze, an edge 5xx, an expired Hrana stream) rather than because of the SQL itself.
 * Constraint violations and other SQLite errors are never transient.
 */
export function isTransientDbError(err: unknown): boolean {
  let e = err as { code?: unknown; status?: unknown; message?: unknown; cause?: unknown } | null | undefined;
  for (let depth = 0; e && typeof e === 'object' && depth < 5; depth++) {
    if (typeof e.code === 'string' && /^SQLITE_(?!UNKNOWN)/.test(e.code)) return false;
    if (typeof e.code === 'string' && TRANSIENT_CODES.has(e.code)) return true;
    if (typeof e.status === 'number' && TRANSIENT_HTTP_STATUS.has(e.status)) return true;
    if (typeof e.message === 'string' && TRANSIENT_MESSAGE.test(e.message)) return true;
    e = e.cause as typeof e;
  }
  return false;
}

const RETRY_DELAYS_MS = [120, 400, 1000];
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * Runs a remote operation, retrying transport failures with backoff. Safe for every statement this
 * app issues outside a transaction: they are reads or idempotent writes (fixed-id UPDATE/DELETE,
 * INSERT with a fresh random id that fails as a duplicate instead of writing twice); the one counter
 * (rate_limits) may at worst count a request twice.
 */
async function withRetry<T>(op: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await op();
    } catch (err) {
      if (attempt >= RETRY_DELAYS_MS.length || !isTransientDbError(err)) throw err;
      await sleep(RETRY_DELAYS_MS[attempt] + Math.floor(Math.random() * 80));
    }
  }
}

/**
 * Serialises a local database while a transaction is open: the client's only connection belongs
 * to the transaction until it settles, so other statements wait here instead of failing.
 */
class Gate {
  private held: Promise<void> | null = null;

  async wait(): Promise<void> {
    while (this.held) await this.held;
  }

  async acquire(): Promise<() => void> {
    await this.wait();
    let release!: () => void;
    this.held = new Promise<void>((r) => (release = r));
    return () => {
      this.held = null;
      release();
    };
  }
}

/** Exported for tests; use createDatabase / getDatabase. */
export class LibsqlDb implements Db {
  private readonly gate = new Gate();
  readonly isLocal: boolean;

  private readyPromise: Promise<void> | null = null;

  constructor(private readonly client: Client, isLocal: boolean, private readonly setup?: () => Promise<void>) {
    this.isLocal = isLocal;
  }

  /**
   * Opens/migrates the database once. A failed attempt is NOT cached: the next statement tries
   * again, so one network blip during a serverless cold start cannot leave the instance answering
   * every request with a 500 until it is recycled.
   */
  ready(): Promise<void> {
    if (!this.setup) return Promise.resolve();
    if (!this.readyPromise) {
      this.readyPromise = this.setup().catch((err) => {
        this.readyPromise = null;
        throw err;
      });
    }
    return this.readyPromise;
  }

  private exec_: Executor = async (sql, args) => {
    await this.ready();
    if (this.isLocal) {
      await this.gate.wait();
      return this.client.execute({ sql, args });
    }
    return withRetry(() => this.client.execute({ sql, args }));
  };

  prepare(sql: string): Statement {
    return makeStatement(this.exec_, sql);
  }

  async exec(sql: string): Promise<void> {
    await this.ready();
    if (this.isLocal) {
      await this.gate.wait();
      await this.client.executeMultiple(sql);
      return;
    }
    // Callers only pass idempotent DDL / migrations here (CREATE ... IF NOT EXISTS, guarded ALTERs).
    await withRetry(() => this.client.executeMultiple(sql));
  }

  async transaction<T>(fn: (tx: Db) => Promise<T>): Promise<T> {
    await this.ready();
    if (this.isLocal) return this.localTransaction(fn);
    // A transaction that failed for a transport reason before COMMIT was sent was rolled back by the
    // server (its stream is gone), so running it again from the start is safe. Once COMMIT is in
    // flight the outcome is unknown and the error is passed on unchanged.
    for (let attempt = 0; ; attempt++) {
      const state = { committing: false };
      try {
        return await this.remoteTransaction(fn, state);
      } catch (err) {
        if (state.committing || attempt >= RETRY_DELAYS_MS.length - 1 || !isTransientDbError(err)) throw err;
        await sleep(RETRY_DELAYS_MS[attempt] + Math.floor(Math.random() * 80));
      }
    }
  }

  /**
   * The local client has a single connection (so PRAGMAs such as foreign_keys stay in force), and
   * an open transaction holds it. Other statements wait at the gate until it commits.
   */
  private async localTransaction<T>(fn: (tx: Db) => Promise<T>): Promise<T> {
    const release = await this.gate.acquire();
    try {
      return await this.remoteTransaction(fn);
    } finally {
      release();
    }
  }

  /** Interactive transaction: a libSQL stream (Turso) or the borrowed local connection. */
  private async remoteTransaction<T>(fn: (tx: Db) => Promise<T>, state = { committing: false }): Promise<T> {
    const tx: Transaction = await this.client.transaction('write');
    try {
      const result = await fn(new TxDb((sql, args) => tx.execute({ sql, args }), false));
      state.committing = true;
      await tx.commit();
      return result;
    } catch (err) {
      await tx.rollback().catch(() => {});
      throw err;
    } finally {
      tx.close();
    }
  }

  close(): void {
    this.client.close();
  }
}

/** The handle passed to a transaction callback. Nested transactions simply join the outer one. */
class TxDb implements Db {
  constructor(private readonly execute: Executor, readonly isLocal: boolean) {}

  prepare(sql: string): Statement {
    return makeStatement(this.execute, sql);
  }

  async exec(sql: string): Promise<void> {
    for (const stmt of sql.split(';').map((s) => s.trim()).filter(Boolean)) await this.execute(stmt, []);
  }

  async transaction<T>(fn: (tx: Db) => Promise<T>): Promise<T> {
    return fn(this);
  }
}

export interface DatabaseConfig {
  url: string;
  authToken?: string;
}

/** Resolves the database location from the environment. */
export function databaseConfigFromEnv(): DatabaseConfig {
  const url = process.env.DATABASE_URL || process.env.TURSO_DATABASE_URL;
  const authToken = process.env.DATABASE_AUTH_TOKEN || process.env.TURSO_AUTH_TOKEN || undefined;
  if (url) return { url, authToken };
  if (process.env.VERCEL) {
    throw new Error('DATABASE_URL (or TURSO_DATABASE_URL) must point at a Turso database on Vercel; local files do not persist there.');
  }
  return { url: `file:${process.env.DATABASE_PATH || './data/securebox.db'}` };
}

function isLocalUrl(url: string): boolean {
  return url === ':memory:' || url.startsWith('file:');
}

/**
 * Opens a database. Local files get WAL, foreign keys and a busy timeout. With `init` (the
 * default) the schema is created/migrated before the first statement runs.
 */
export function createDatabase(config: DatabaseConfig | string, opts: { init?: boolean } = {}): Db & { close(): void } {
  const cfg = typeof config === 'string' ? { url: config } : config;
  const local = isLocalUrl(cfg.url);
  if (local && cfg.url.startsWith('file:')) {
    const dir = path.dirname(cfg.url.slice('file:'.length));
    if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }
  // One local connection: keeps per-connection PRAGMAs, and SQLite allows one writer anyway.
  const client = createClient({ url: cfg.url, authToken: cfg.authToken, ...(local ? { concurrency: 1, timeout: 5000 } : {}) });

  const setup = async (): Promise<void> => {
    if (local) {
      if (cfg.url !== ':memory:') await client.execute('PRAGMA journal_mode = WAL');
      await client.execute('PRAGMA foreign_keys = ON');
    }
    if (opts.init !== false) await ensureSchema(new LibsqlDb(client, local));
  };
  const db = new LibsqlDb(client, local, setup);
  // Start opening now; a failure is surfaced (and retried) on first use, not as an unhandled rejection.
  db.ready().catch(() => {});
  return db;
}

let dbInstance: (Db & { close(): void }) | null = null;

/** The process-wide database, opened (and its schema migrated) on first use. */
export function getDatabase(): Db {
  if (!dbInstance) dbInstance = createDatabase(databaseConfigFromEnv());
  return dbInstance;
}

export function closeDatabase(): void {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

/**
 * Brings the schema up to date, skipping the work when this exact schema code already ran against
 * the database. A full initSchema is ~25 sequential round trips; on a serverless cold start against
 * a remote database that is seconds of latency and many chances for a network blip, so a matching
 * fingerprint (a hash of the migration code itself, so it changes whenever the schema code does)
 * reduces it to one query. Every step of initSchema is idempotent, so re-running it is always safe.
 */
export async function ensureSchema(db: Db): Promise<void> {
  const fingerprint = crypto
    .createHash('sha256')
    .update(initSchema.toString())
    .update(migrateAddColumn.toString())
    .digest('hex');
  try {
    const row = (await db.prepare(`SELECT value FROM schema_meta WHERE key = 'fingerprint'`).get()) as { value: string } | undefined;
    if (row?.value === fingerprint) return;
  } catch {
    // No schema_meta table yet (first run on this database): fall through to a full migration.
  }
  await initSchema(db);
  await db.exec(`CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  await db
    .prepare(`INSERT INTO schema_meta (key, value) VALUES ('fingerprint', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
    .run(fingerprint);
}

export async function initSchema(db: Db): Promise<void> {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL COLLATE NOCASE,
      email TEXT UNIQUE NOT NULL COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      storage_quota_bytes INTEGER NOT NULL DEFAULT 104857600,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_keypairs (
      user_id TEXT PRIMARY KEY,
      public_key_jwk TEXT NOT NULL,
      encrypted_private_key TEXT NOT NULL,
      key_version INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      session_token_hash TEXT UNIQUE NOT NULL,
      csrf_token TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      last_active_at INTEGER NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS password_resets (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash TEXT UNIQUE NOT NULL,
      expires_at INTEGER NOT NULL,
      used INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      name TEXT NOT NULL,
      ciphertext_size INTEGER NOT NULL,
      plaintext_size INTEGER NOT NULL,
      mime_type TEXT NOT NULL,
      format_version INTEGER NOT NULL,
      file_count INTEGER NOT NULL DEFAULT 1,
      storage_path TEXT NOT NULL,
      sha256_ciphertext TEXT NOT NULL,
      wrapped_key_owner TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS document_shares (
      id TEXT PRIMARY KEY,
      document_id TEXT NOT NULL,
      sender_id TEXT NOT NULL,
      recipient_id TEXT NOT NULL,
      wrapped_key_recipient TEXT NOT NULL,
      ephemeral_public_key_jwk TEXT NOT NULL,
      permission TEXT NOT NULL DEFAULT 'read',
      status TEXT NOT NULL DEFAULT 'active',
      created_at INTEGER NOT NULL,
      revoked_at INTEGER,
      FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
      FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      action TEXT NOT NULL,
      resource_type TEXT,
      resource_id TEXT,
      ip_address TEXT,
      status TEXT NOT NULL,
      details TEXT,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(session_token_hash);
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_documents_owner ON documents(owner_id);
    CREATE INDEX IF NOT EXISTS idx_shares_recipient ON document_shares(recipient_id);
    CREATE INDEX IF NOT EXISTS idx_shares_document ON document_shares(document_id);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);

    -- Stage 4: retired sharing keypairs, kept (still KEK-encrypted) so shares wrapped to an
    -- older public key remain decryptable after rotation.
    CREATE TABLE IF NOT EXISTS user_keypair_history (
      user_id TEXT NOT NULL,
      key_version INTEGER NOT NULL,
      public_key_jwk TEXT NOT NULL,
      encrypted_private_key TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      retired_at INTEGER NOT NULL,
      PRIMARY KEY (user_id, key_version),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    -- Stage 4: offline recovery kit. wrapped_kek is the vault KEK sealed under a client-held
    -- recovery secret; the server never sees the secret or the KEK.
    CREATE TABLE IF NOT EXISTS recovery_kits (
      user_id TEXT PRIMARY KEY,
      wrapped_kek TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('code', 'shamir')),
      threshold INTEGER,
      share_count INTEGER,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  await migrateAddColumn(db, 'document_shares', 'recipient_key_version', 'INTEGER NOT NULL DEFAULT 1');
  // v2 credentials: Argon2id parameters for the authKey (NULL = legacy raw-password account) and
  // the random vault key sealed under the browser-only passwordKey (NULL = legacy password-derived KEK).
  await migrateAddColumn(db, 'users', 'auth_kdf', 'TEXT');
  await migrateAddColumn(db, 'users', 'vault_key_wrap', 'TEXT');
  await db.exec(`CREATE TABLE IF NOT EXISTS server_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`);

  // A kit counts as protection only once the user confirms they stored the code. Kits that existed
  // before this column were created through an explicit, confirmed flow, so mark them confirmed.
  if (await migrateAddColumn(db, 'recovery_kits', 'confirmed_at', 'INTEGER')) {
    await db.exec(`UPDATE recovery_kits SET confirmed_at = created_at WHERE confirmed_at IS NULL`);
  }

  // Retention: nothing destructive happens at once. A deleted document is hidden (deleted_at) and a
  // reset vault is moved into an archive (archive_id); key material an operation overwrites is
  // snapshotted in vault_archives. All of it can be restored for 7 days, then it is purged.
  await migrateAddColumn(db, 'documents', 'deleted_at', 'INTEGER');
  await migrateAddColumn(db, 'documents', 'archive_id', 'TEXT');
  await migrateAddColumn(db, 'document_shares', 'archive_id', 'TEXT');
  await db.exec(`
    CREATE TABLE IF NOT EXISTS vault_archives (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      reason TEXT NOT NULL,
      snapshot TEXT NOT NULL,
      document_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      purge_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_vault_archives_user ON vault_archives(user_id);
    CREATE INDEX IF NOT EXISTS idx_vault_archives_purge ON vault_archives(purge_at);
    CREATE INDEX IF NOT EXISTS idx_documents_archive ON documents(archive_id);
    CREATE INDEX IF NOT EXISTS idx_documents_deleted ON documents(deleted_at);
    CREATE INDEX IF NOT EXISTS idx_shares_archive ON document_shares(archive_id);
  `);

  // Serverless storage: encrypted .sbox bytes live in the database as fixed-size chunks (see
  // ./blobstore), so nothing depends on a persistent local disk. storage_path = 'db:' marks them.
  await db.exec(`
    CREATE TABLE IF NOT EXISTS document_chunks (
      document_id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      data BLOB NOT NULL,
      PRIMARY KEY (document_id, seq)
    );

    -- Chunked uploads in progress (one row per upload; chunks are keyed by the future document id).
    CREATE TABLE IF NOT EXISTS pending_uploads (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      meta TEXT NOT NULL,
      total_size INTEGER NOT NULL,
      received INTEGER NOT NULL DEFAULT 0,
      next_seq INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_pending_uploads_owner ON pending_uploads(owner_id);

    -- Shared rate-limit counters, so limits hold across serverless instances.
    CREATE TABLE IF NOT EXISTS rate_limits (
      key TEXT PRIMARY KEY,
      count INTEGER NOT NULL,
      reset_at INTEGER NOT NULL
    );
  `);

  // Sharing for free hosting: a share expires (expires_at, NULL = never for older shares), and a
  // document uploaded only to be sent (share_only = 1) is removed once none of its shares is active.
  await migrateAddColumn(db, 'document_shares', 'expires_at', 'INTEGER');
  await migrateAddColumn(db, 'documents', 'share_only', 'INTEGER NOT NULL DEFAULT 0');

  // Email confirmation (see ./emailVerification). Accounts that existed before this column were
  // never asked to confirm, so they are treated as confirmed instead of being locked out.
  if (await migrateAddColumn(db, 'users', 'email_verified_at', 'INTEGER')) {
    await db.exec(`UPDATE users SET email_verified_at = created_at WHERE email_verified_at IS NULL`);
  }
  await db.exec(`
    CREATE TABLE IF NOT EXISTS email_verifications (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      token_hash TEXT UNIQUE NOT NULL,
      expires_at INTEGER NOT NULL,
      used INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_email_verifications_user ON email_verifications(user_id);
  `);

  // Libraries: named folders ("projects") a user files documents into, typically the files they
  // exchange with one collaborator. An item always points at a document the library's owner owns:
  // a received file is first copied into the recipient's own storage (copied_from = the sender's
  // document id), so it outlives the share. Removing a library or an item never deletes a document.
  await migrateAddColumn(db, 'documents', 'copied_from', 'TEXT');
  await db.exec(`
    CREATE TABLE IF NOT EXISTS libraries (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      name TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_libraries_owner ON libraries(owner_id);

    CREATE TABLE IF NOT EXISTS library_items (
      library_id TEXT NOT NULL,
      document_id TEXT NOT NULL,
      direction TEXT NOT NULL CHECK (direction IN ('own', 'sent', 'received')),
      counterpart_id TEXT,
      added_at INTEGER NOT NULL,
      PRIMARY KEY (library_id, document_id),
      FOREIGN KEY (library_id) REFERENCES libraries(id) ON DELETE CASCADE,
      FOREIGN KEY (document_id) REFERENCES documents(id) ON DELETE CASCADE,
      FOREIGN KEY (counterpart_id) REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS idx_library_items_document ON library_items(document_id);
    CREATE INDEX IF NOT EXISTS idx_documents_copied_from ON documents(owner_id, copied_from);
  `);
}

/** Idempotent ALTER TABLE ADD COLUMN for databases created before a column existed. */
async function migrateAddColumn(db: Db, table: string, column: string, definition: string): Promise<boolean> {
  const cols = (await db.prepare(`PRAGMA table_info(${table})`).all()) as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    try {
      await db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    } catch (err) {
      // Two serverless instances can migrate at once; the loser sees "duplicate column".
      if (!/duplicate column/i.test(err instanceof Error ? err.message : String(err))) throw err;
      return false;
    }
    return true;
  }
  return false;
}
