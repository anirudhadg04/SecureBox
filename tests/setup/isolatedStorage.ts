/**
 * Gives every test file its own throwaway database and vault directory.
 *
 * Without this, tests that start the real server fall back to ./data/securebox.db, the same
 * file a local server or a Docker container with ./data mounted is using. Writing to it from two
 * sides (especially across the Docker Desktop file share, where SQLite locks do not work) corrupts
 * it. Runs before each test file imports any server code; the server reads these paths lazily.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterAll } from 'vitest';
import { kdfConfig, MIN_ARGON2 } from '../../src/core/crypto/passwordKdf';

// Argon2id at the server-enforced minimum keeps the suite fast; production uses kdfConfig defaults.
Object.assign(kdfConfig, MIN_ARGON2);

// libSQL releases a database file only when its handle is garbage collected, so on Windows a
// test file's own directory often cannot be removed when it finishes. Directories left by earlier
// runs are unlocked by now: sweep those (older than an hour, so parallel workers are safe).
for (const name of fs.readdirSync(os.tmpdir())) {
  if (!name.startsWith('securebox-test-')) continue;
  const old = path.join(os.tmpdir(), name);
  try {
    if (Date.now() - fs.statSync(old).mtimeMs > 60 * 60 * 1000) fs.rmSync(old, { recursive: true, force: true });
  } catch {
    // Still in use or already gone.
  }
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securebox-test-'));
process.env.DATABASE_PATH = path.join(dir, 'securebox.db');
// DATABASE_URL wins over DATABASE_PATH, and the server loads .env (dotenv never overrides a
// variable that is already set). Pin it to the throwaway file so a Turso URL in .env can never
// send test data to a real database.
process.env.DATABASE_URL = `file:${process.env.DATABASE_PATH}`;
delete process.env.TURSO_DATABASE_URL;
delete process.env.DATABASE_AUTH_TOKEN;
delete process.env.TURSO_AUTH_TOKEN;
// Likewise never send real email from a developer's .env SMTP settings (empty, so dotenv keeps
// them unset-equivalent). Tests that need mail install a fake sender with setMailSenderForTesting.
for (const key of ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS', 'SMTP_FROM']) process.env[key] = '';
process.env.VAULT_STORAGE_DIR = path.join(dir, 'vault_storage');
// The suite was written against a 100 MB per-account quota (e.g. a 60 MiB upload must fit);
// the 25 MB production default is covered by its own test.
process.env.USER_STORAGE_QUOTA_BYTES = String(100 * 1024 * 1024);

afterAll(async () => {
  try {
    const { closeDatabase } = await import('../../server/db');
    closeDatabase();
  } catch {
    // Server code was never loaded by this file.
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  } catch {
    // Locked until GC (see above); a later run removes it.
  }
});
