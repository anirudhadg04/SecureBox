import type { Argon2Params, AuthKdf, VaultKeyWrap } from '../core/crypto/passwordKdf';

/** Proof of the account password: authKey for upgraded accounts, the raw password only for legacy ones. */
export type Credential = { authKey: string } | { password: string };

export interface KeyParams {
  authKdf: AuthKdf;
  vaultKeyWrap: VaultKeyWrap | null;
}

export interface User {
  id: string;
  username: string;
  email: string;
  role: string;
  storageQuotaBytes: number;
}

export interface VaultDocument {
  id: string;
  name: string;
  ciphertext_size: number;
  plaintext_size: number;
  mime_type: string;
  format_version: number;
  file_count: number;
  sha256_ciphertext: string;
  wrapped_key_owner: string;
  created_at: number;
  updated_at: number;
  active_shares_count?: number;
}

/** A document in "Recently deleted": restorable until purge_at. */
export interface DeletedDocument extends Omit<VaultDocument, 'sha256_ciphertext' | 'updated_at' | 'active_shares_count'> {
  deleted_at: number;
  purge_at: number;
}

export type RestorePointReason = 'vault_reset' | 'rekey' | 'vault_key_resealed' | 'recovery_kit_replaced' | 'restore';

/** A previous state of the vault (or of its keys) kept for 7 days after an operation replaced it. */
export interface RestorePoint {
  id: string;
  reason: RestorePointReason;
  documentCount: number;
  createdAt: number;
  purgeAt: number;
}

export interface SharedDocumentItem {
  share_id: string;
  document_id: string;
  wrapped_key_recipient: string;
  ephemeralPublicKeyJwk: JsonWebKey;
  /** Which of the recipient's sharing key versions this share is wrapped to. */
  recipient_key_version: number;
  shared_at: number;
  sender_username: string;
  document_name: string;
  ciphertext_size: number;
  plaintext_size: number;
  mime_type: string;
  format_version: number;
  file_count: number;
}

export interface SharedByMeDocumentItem {
  share_id: string;
  document_id: string;
  status: string;
  permission: string;
  shared_at: number;
  recipient_username: string;
  document_name: string;
  ciphertext_size: number;
  plaintext_size: number;
  mime_type: string;
  format_version: number;
  file_count: number;
}

export interface RetiredKeypair {
  keyVersion: number;
  publicKeyJwk: JsonWebKey;
  encryptedPrivateKey: string;
  createdAt: number;
  retiredAt: number;
}

export interface RecoveryKitRecord {
  wrappedKek: string;
  kind: 'code' | 'shamir';
  threshold: number | null;
  shareCount: number | null;
  createdAt: number;
  /** False until the user confirms they stored the code; an unconfirmed kit is not relied on. */
  confirmed: boolean;
}

export interface BinaryUploadMeta {
  name: string;
  plaintextSize: number;
  formatVersion: 1 | 2 | 3;
  fileCount: number;
  mimeType?: string;
  wrappedKeyOwner: string;
}

/** Error carrying the HTTP status, so callers can distinguish "not found" from failures. */
export class ApiError extends Error {
  constructor(message: string, public readonly status: number) {
    super(message);
    this.name = 'ApiError';
  }
}

function base64UrlEncodeUtf8(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export class ApiService {
  private csrfToken: string | null = null;
  private abortController: AbortController = new AbortController();
  private onUnauthorizedCallback: (() => void) | null = null;

  setCsrfToken(token: string | null): void {
    this.csrfToken = token;
  }

  getCsrfToken(): string | null {
    return this.csrfToken;
  }

  onUnauthorized(cb: () => void): void {
    this.onUnauthorizedCallback = cb;
  }

  cancelPendingRequests(): void {
    this.abortController.abort();
    this.abortController = new AbortController();
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const headers = new Headers(options.headers || {});
    if (this.csrfToken && !['GET', 'HEAD', 'OPTIONS'].includes(options.method || 'GET')) {
      headers.set('X-SecureBox-CSRF', this.csrfToken);
    }
    if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }

    const signal = options.signal || this.abortController.signal;

    let response: globalThis.Response;
    try {
      response = await fetch(endpoint, {
        credentials: options.credentials || 'include',
        ...options,
        headers,
        signal,
      });
    } catch (err: unknown) {
      // Match on name/signal rather than `instanceof Error`: a DOMException from another realm
      // (iframe, polyfill, test DOM) is not an instance of this realm's Error.
      if ((err as { name?: unknown } | null)?.name === 'AbortError' || signal.aborted) {
        throw new Error('Request cancelled');
      }
      throw err;
    }

    if (
      response.status === 401 &&
      !endpoint.includes('/api/auth/login') &&
      !endpoint.includes('/api/auth/register') &&
      !endpoint.includes('/api/auth/me')
    ) {
      if (this.onUnauthorizedCallback) {
        this.onUnauthorizedCallback();
      }
    }

    if (!response.ok) {
      let errorMessage = `Request failed (${response.status})`;
      try {
        const errorData = await response.json();
        if (errorData.error) errorMessage = errorData.error;
      } catch {
        // Fall back to default
      }
      throw new ApiError(errorMessage, response.status);
    }

    // For file download blobs
    if (response.headers.get('content-type')?.includes('application/octet-stream')) {
      return (await response.blob()) as unknown as T;
    }

    return response.json() as Promise<T>;
  }

  // Auth endpoints
  async register(
    username: string,
    email: string,
    keys: { authKey: string; kdf: Argon2Params; vaultKeyWrap: VaultKeyWrap }
  ): Promise<{ user: User; csrfToken: string; keyParams: KeyParams }> {
    const data = await this.request<{ user: User; csrfToken: string; keyParams: KeyParams }>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, email, ...keys }),
    });
    this.csrfToken = data.csrfToken;
    return data;
  }

  /** Argon2id parameters for an identifier (decoys for unknown ones), or legacy. */
  async prelogin(identifier: string): Promise<AuthKdf> {
    const data = await this.request<{ kdf: AuthKdf }>('/api/auth/prelogin', { method: 'POST', body: JSON.stringify({ identifier }) });
    return data.kdf;
  }

  async login(identifier: string, credential: Credential): Promise<{ user: User; csrfToken: string; keyParams: KeyParams }> {
    const data = await this.request<{ user: User; csrfToken: string; keyParams: KeyParams }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ identifier, ...credential }),
    });
    this.csrfToken = data.csrfToken;
    return data;
  }

  async logout(): Promise<void> {
    try {
      await this.request('/api/auth/logout', { method: 'POST' });
    } finally {
      this.csrfToken = null;
      this.cancelPendingRequests();
    }
  }

  async getMe(): Promise<{ user: User | null; csrfToken?: string }> {
    try {
      const data = await this.request<{ user: User | null; csrfToken?: string }>('/api/auth/me');
      if (data.csrfToken) this.csrfToken = data.csrfToken;
      return data;
    } catch {
      return { user: null };
    }
  }

  async forgotPassword(email: string): Promise<{ message: string; devResetToken?: string }> {
    return this.request<{ message: string; devResetToken?: string }>('/api/auth/forgot-password', {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
  }

  async resetPassword(token: string, keys: { authKey: string; kdf: Argon2Params }): Promise<{ message: string }> {
    return this.request<{ message: string }>('/api/auth/reset-password', {
      method: 'POST',
      body: JSON.stringify({ token, ...keys }),
    });
  }

  async getKeyParams(): Promise<KeyParams> {
    return this.request<KeyParams>('/api/auth/key-params');
  }

  /** One-time move of a legacy account to authKey sign-in. */
  async upgradeAuth(payload: { password: string; authKey: string; kdf: Argon2Params }): Promise<KeyParams> {
    return this.request<KeyParams>('/api/auth/upgrade-auth', { method: 'POST', body: JSON.stringify(payload) });
  }

  // Document Vault endpoints
  async listDocuments(): Promise<{ documents: VaultDocument[]; usageBytes: number; quotaBytes: number; hiddenBytes?: number }> {
    return this.request('/api/documents');
  }

  async uploadDocument(payload: {
    name: string;
    ciphertextBase64: string;
    plaintextSize: number;
    mimeType: string;
    formatVersion: number;
    fileCount: number;
    sha256Ciphertext: string;
    wrappedKeyOwner: string;
  }): Promise<{ id: string; name: string }> {
    return this.request('/api/documents', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  /**
   * Streams an .sbox Blob to the server as a raw binary body (no base64, no 50 MB JSON cap).
   * The server hashes the ciphertext itself while writing it to disk.
   */
  async uploadDocumentBinary(sbox: Blob, meta: BinaryUploadMeta): Promise<{ id: string; name: string; ciphertextSize: number }> {
    return this.request('/api/documents/upload', {
      method: 'POST',
      body: sbox,
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-SecureBox-Name': encodeURIComponent(meta.name),
        'X-SecureBox-Wrapped-Key': base64UrlEncodeUtf8(meta.wrappedKeyOwner),
        'X-SecureBox-Plaintext-Size': String(meta.plaintextSize),
        'X-SecureBox-Format-Version': String(meta.formatVersion),
        'X-SecureBox-File-Count': String(meta.fileCount),
        'X-SecureBox-Mime': meta.mimeType || 'application/octet-stream',
      },
    });
  }

  async downloadDocumentBlob(docId: string): Promise<Blob> {
    return this.request<Blob>(`/api/documents/${docId}/download`);
  }

  /** Moves the document to Recently deleted (restorable for 7 days). */
  async deleteDocument(docId: string): Promise<{ message: string; purgeAt?: number }> {
    return this.request(`/api/documents/${docId}`, { method: 'DELETE' });
  }

  async listDeletedDocuments(): Promise<{ documents: DeletedDocument[] }> {
    return this.request('/api/documents/deleted');
  }

  async restoreDocument(docId: string): Promise<void> {
    await this.request(`/api/documents/${docId}/restore`, { method: 'POST' });
  }

  async updateDocumentWrappedKey(docId: string, wrappedKeyOwner: string): Promise<{ message: string }> {
    return this.request(`/api/documents/${docId}/wrapped-key`, {
      method: 'PATCH',
      body: JSON.stringify({ wrappedKeyOwner }),
    });
  }

  // Sharing endpoints
  async getRecipientPublicKey(username: string): Promise<{ userId: string; username: string; publicKeyJwk: JsonWebKey; keyVersion: number }> {
    return this.request(`/api/sharing/public-key/${encodeURIComponent(username)}`);
  }

  async saveSharingKeypair(payload: { publicKeyJwk: JsonWebKey; encryptedPrivateKey: string }): Promise<void> {
    await this.request('/api/sharing/keypair', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  /**
   * Returns null only when the account genuinely has no keypair (404). Any other failure throws,
   * so a transient error can never be mistaken for "no key yet" and trigger a fresh keypair.
   */
  async getMyKeypair(): Promise<{ publicKeyJwk: JsonWebKey; encryptedPrivateKey: string; keyVersion: number } | null> {
    try {
      return await this.request('/api/sharing/keypair');
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }
  }

  async getKeypairHistory(): Promise<{ keys: RetiredKeypair[] }> {
    return this.request('/api/sharing/keypair/history');
  }

  async rotateSharingKeypair(payload: {
    publicKeyJwk: JsonWebKey;
    encryptedPrivateKey: string;
    expectedKeyVersion: number;
    rewrappedShares: Array<{ shareId: string; wrappedKeyRecipient: string; ephemeralPublicKeyJwk: JsonWebKey }>;
  }): Promise<{ keyVersion: number; rewrappedShares: number }> {
    return this.request('/api/sharing/keypair/rotate', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async verifyPassword(credential: Credential): Promise<boolean> {
    try {
      await this.request('/api/auth/verify-password', { method: 'POST', body: JSON.stringify(credential) });
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) return false;
      throw err;
    }
  }

  // Recovery kit endpoints
  async getRecoveryKit(): Promise<RecoveryKitRecord | null> {
    try {
      return await this.request('/api/recovery/kit');
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }
  }

  /** Returns false only when `ifAbsent` is set and the server already has a kit (409). */
  async saveRecoveryKit(
    kit: { wrappedKek: string; kind: 'code' | 'shamir'; threshold?: number; shareCount?: number },
    options: { ifAbsent?: boolean } = {}
  ): Promise<boolean> {
    try {
      await this.request('/api/recovery/kit', { method: 'PUT', body: JSON.stringify({ ...kit, ifAbsent: options.ifAbsent === true }) });
      return true;
    } catch (err) {
      if (options.ifAbsent && err instanceof ApiError && err.status === 409) return false;
      throw err;
    }
  }

  async confirmRecoveryKit(wrappedKek: string): Promise<void> {
    await this.request('/api/recovery/kit/confirm', { method: 'POST', body: JSON.stringify({ wrappedKek }) });
  }

  async deleteRecoveryKit(): Promise<void> {
    await this.request('/api/recovery/kit', { method: 'DELETE' });
  }

  async rekeyVault(payload: {
    /** Current account credential; the server refuses the re-key without it. */
    credential: Credential;
    /** Moves the vault to a new random vault key sealed under the current password. */
    vaultKeyWrap?: VaultKeyWrap;
    encryptedPrivateKey: string | null;
    history: Array<{ keyVersion: number; encryptedPrivateKey: string }>;
    documents: Array<{ id: string; wrappedKeyOwner: string }>;
    recoveryKit: { wrappedKek: string; kind: 'code' | 'shamir'; threshold?: number; shareCount?: number } | null;
  }): Promise<{ message: string }> {
    const { credential, ...rest } = payload;
    return this.request('/api/recovery/rekey', { method: 'POST', body: JSON.stringify({ ...credential, ...rest }) });
  }

  /** Starts an empty vault; the old one becomes a restore point for 7 days. See /api/recovery/reset-vault. */
  async resetVault(credential: Credential, confirm: string, vaultKeyWrap: VaultKeyWrap | null): Promise<{ documents: number }> {
    return this.request('/api/recovery/reset-vault', { method: 'POST', body: JSON.stringify({ ...credential, confirm, vaultKeyWrap }) });
  }

  /** Re-seals the unchanged vault key under the current password (after recovery). */
  async putVaultKeyWrap(credential: Credential, vaultKeyWrap: VaultKeyWrap): Promise<void> {
    await this.request('/api/recovery/vault-key-wrap', { method: 'PUT', body: JSON.stringify({ ...credential, vaultKeyWrap }) });
  }

  async listRestorePoints(): Promise<RestorePoint[]> {
    return (await this.request<{ archives: RestorePoint[] }>('/api/recovery/archives')).archives;
  }

  async restoreRestorePoint(credential: Credential, id: string): Promise<{ documents: number }> {
    return this.request(`/api/recovery/archives/${encodeURIComponent(id)}/restore`, { method: 'POST', body: JSON.stringify(credential) });
  }

  async shareDocument(payload: {
    documentId: string;
    recipientUsername: string;
    wrappedKeyRecipient: string;
    ephemeralPublicKeyJwk: JsonWebKey;
    /** keyVersion returned by getRecipientPublicKey for the key that was wrapped to. */
    recipientKeyVersion: number;
  }): Promise<{ shareId: string }> {
    return this.request('/api/sharing/share', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  async listSharedWithMe(): Promise<{ shares: SharedDocumentItem[] }> {
    return this.request('/api/sharing/shared-with-me');
  }

  async listSharedByMe(): Promise<{ shares: SharedByMeDocumentItem[] }> {
    return this.request('/api/sharing/shared-by-me');
  }

  async revokeShare(shareId: string): Promise<{ message: string }> {
    return this.request('/api/sharing/revoke', {
      method: 'POST',
      body: JSON.stringify({ shareId }),
    });
  }
}

export const api = new ApiService();
