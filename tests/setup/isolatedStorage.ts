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

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'securebox-test-'));
process.env.DATABASE_PATH = path.join(dir, 'securebox.db');
process.env.VAULT_STORAGE_DIR = path.join(dir, 'vault_storage');

afterAll(async () => {
  try {
    const { closeDatabase } = await import('../../server/db');
    closeDatabase();
  } catch {
    // Server code was never loaded by this file.
  }
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
});
