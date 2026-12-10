import fs from 'fs';
import path from 'path';

export function getStorageDir(): string {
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
