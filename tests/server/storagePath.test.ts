import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { resolveStoragePath } from '../../server/routes/documents';

describe('resolveStoragePath (cross-platform vault portability)', () => {
  let tmpDir: string;
  let originalStorageDir: string | undefined;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sbox-storage-'));
    originalStorageDir = process.env.VAULT_STORAGE_DIR;
    process.env.VAULT_STORAGE_DIR = tmpDir;
  });

  afterEach(() => {
    if (originalStorageDir === undefined) {
      delete process.env.VAULT_STORAGE_DIR;
    } else {
      process.env.VAULT_STORAGE_DIR = originalStorageDir;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('resolves a Windows-style backslash path when VAULT_STORAGE_DIR has been relocated', () => {
    const fileId = 'relocated-doc-test.sbox';
    const expected = path.join(tmpDir, fileId);
    fs.writeFileSync(expected, 'cipher');

    const resolved = resolveStoragePath(`data\\vault_storage\\${fileId}`);
    expect(resolved).toBe(expected);
  });

  it('normalizes backslashes even when the file does not exist', () => {
    const resolved = resolveStoragePath('data\\vault_storage\\missing.sbox');
    expect(resolved).toBe('data/vault_storage/missing.sbox');
  });
});
