/**
 * Test helper: what the browser does for v2 credentials (Argon2id + HKDF), for tests that drive
 * the HTTP API directly instead of through AuthContext. The password itself never goes on the wire.
 */
import {
  derivePasswordKeys,
  generateVaultKeyBytes,
  isArgon2,
  newArgon2Params,
  wrapVaultKey,
  type Argon2Params,
  type AuthKdf,
  type VaultKeyWrap,
} from '../../src/core/crypto/passwordKdf';
import { importMasterKekBytes } from '../../src/core/crypto/sharingKeyUtils';

export interface V2Registration {
  authKey: string;
  kdf: Argon2Params;
  vaultKeyWrap: VaultKeyWrap;
  /** The raw vault key, for tests that wrap document keys themselves. */
  vaultKey: Uint8Array;
}

/** Body fields for POST /api/auth/register (plus the vault key the test keeps). */
export async function v2Registration(password: string): Promise<V2Registration> {
  const keys = await derivePasswordKeys(password, newArgon2Params());
  const vaultKey = generateVaultKeyBytes();
  return { authKey: keys.authKey, kdf: keys.kdf, vaultKeyWrap: await wrapVaultKey(vaultKey, keys), vaultKey };
}

export function registrationBody(username: string, email: string, reg: V2Registration) {
  return { username, email, authKey: reg.authKey, kdf: reg.kdf, vaultKeyWrap: reg.vaultKeyWrap };
}

/** The vault key as the CryptoKey AuthContext would hold (masterKek). */
export const vaultKek = (reg: V2Registration) => importMasterKekBytes(reg.vaultKey);

/** Body for POST /api/auth/login, via pre-login like the browser. Legacy accounts send the password. */
export async function loginBody(
  baseUrl: string,
  identifier: string,
  password: string,
  fetchImpl: typeof fetch = fetch
): Promise<{ identifier: string; authKey?: string; password?: string }> {
  const res = await fetchImpl(`${baseUrl}/api/auth/prelogin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ identifier }),
  });
  const { kdf } = (await res.json()) as { kdf: AuthKdf };
  if (!isArgon2(kdf)) return { identifier, password };
  return { identifier, authKey: (await derivePasswordKeys(password, kdf)).authKey };
}

/** Body for POST /api/auth/reset-password. */
export async function resetBody(token: string, newPassword: string) {
  const keys = await derivePasswordKeys(newPassword, newArgon2Params());
  return { token, authKey: keys.authKey, kdf: keys.kdf };
}
