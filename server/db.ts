import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';

let dbInstance: Database.Database | null = null;

export function getDatabase(customPath?: string): Database.Database {
  if (dbInstance) return dbInstance;

  const dbPath = customPath || process.env.DATABASE_PATH || './data/securebox.db';
  const dbDir = path.dirname(dbPath);
  if (!fs.existsSync(dbDir)) {
    fs.mkdirSync(dbDir, { recursive: true });
  }

  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  initSchema(db);
  dbInstance = db;
  return dbInstance;
}

export function closeDatabase(): void {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

export function initSchema(db: Database.Database): void {
  db.exec(`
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

  migrateAddColumn(db, 'document_shares', 'recipient_key_version', 'INTEGER NOT NULL DEFAULT 1');
  // v2 credentials: Argon2id parameters for the authKey (NULL = legacy raw-password account) and
  // the random vault key sealed under the browser-only passwordKey (NULL = legacy password-derived KEK).
  migrateAddColumn(db, 'users', 'auth_kdf', 'TEXT');
  migrateAddColumn(db, 'users', 'vault_key_wrap', 'TEXT');
  db.exec(`CREATE TABLE IF NOT EXISTS server_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL)`);

  // A kit counts as protection only once the user confirms they stored the code. Kits that existed
  // before this column were created through an explicit, confirmed flow, so mark them confirmed.
  if (migrateAddColumn(db, 'recovery_kits', 'confirmed_at', 'INTEGER')) {
    db.exec(`UPDATE recovery_kits SET confirmed_at = created_at WHERE confirmed_at IS NULL`);
  }

  // Retention: nothing destructive happens at once. A deleted document is hidden (deleted_at) and a
  // reset vault is moved into an archive (archive_id); key material an operation overwrites is
  // snapshotted in vault_archives. All of it can be restored for 7 days, then it is purged.
  migrateAddColumn(db, 'documents', 'deleted_at', 'INTEGER');
  migrateAddColumn(db, 'documents', 'archive_id', 'TEXT');
  migrateAddColumn(db, 'document_shares', 'archive_id', 'TEXT');
  db.exec(`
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
}

/** Idempotent ALTER TABLE ADD COLUMN for databases created before a column existed. */
function migrateAddColumn(db: Database.Database, table: string, column: string, definition: string): boolean {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    return true;
  }
  return false;
}
