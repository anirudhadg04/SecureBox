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
  /** False while the account's email is unconfirmed (vault and sharing are refused until then). */
  emailVerified?: boolean;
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
  /** When the recipient loses access (null: shares made before expiry existed never expire). */
  expires_at?: number | null;
}

export interface SharedByMeDocumentItem {
  share_id: string;
  document_id: string;
  /** 'active' | 'revoked' | 'expired' */
  status: string;
  permission: string;
  expires_at?: number | null;
  /** 1 when the file was uploaded only to send it (deleted from the server once shares expire). */
  share_only?: number;
  shared_at: number;
  recipient_username: string;
  document_name: string;
  ciphertext_size: number;
  plaintext_size: number;
  mime_type: string;
  format_version: number;
  file_count: number;
}

/** A named folder ("project") of documents, usually the files exchanged with one collaborator. */
export interface Library {
  id: string;
  name: string;
  created_at: number;
  updated_at: number;
  item_count: number;
  total_size: number;
  /** Usernames the filed documents were sent to or received from. */
  collaborators: string[];
}

/** A document filed in a library. Always one the user owns (received files are copied in). */
export interface LibraryItem extends Omit<VaultDocument, 'active_shares_count'> {
  direction: 'own' | 'sent' | 'received';
  added_at: number;
  counterpart_username: string | null;
}

/** What to file: an own document, a sent share, or a received share (re-wrapped key). */
export type LibraryItemSource =
  | { documentId: string }
  | { shareId: string }
  | { shareId: string; wrappedKeyOwner: string; removeShare: boolean };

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
  /** 'share': uploaded only to send; kept out of the vault and removed when its shares expire. */
  purpose?: 'vault' | 'share';
}

/** Retries a request that failed on the network or with a server error (not 4xx). */
async function withRetry<T>(fn: () => Promise<T>, attempts = 3): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return await fn();
    } catch (err) {
      const status = err instanceof ApiError ? err.status : 0;
      const retryable = (status === 0 || status >= 500) && (err as Error)?.message !== 'Request cancelled';
      if (!retryable || i >= attempts) throw err;
      await new Promise((r) => setTimeout(r, 400 * i));
    }
  }
}

/** Error carrying the HTTP status, so callers can distinguish "not found" from failures. */
export class ApiError extends Error {
  constructor(message: string, public readonly status: number) {
    super(message);
    this.name = 'ApiError';
  }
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
    // Reads are safe to repeat: one retry hides a transient gateway/database blip on a cold start.
    const isRead = ['GET', 'HEAD'].includes((options.method || 'GET').toUpperCase());
    const maxAttempts = isRead ? 2 : 1;

    let response!: globalThis.Response;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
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
        if (attempt < maxAttempts) {
          await new Promise((r) => setTimeout(r, 400));
          continue;
        }
        throw err;
      }
      if (attempt < maxAttempts && [500, 502, 503, 504].includes(response.status)) {
        await new Promise((r) => setTimeout(r, 400));
        if (signal.aborted) throw new Error('Request cancelled');
        continue;
      }
      break;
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

  /** Opens an emailed confirmation link (no session needed: it may be opened on another device). */
  async verifyEmail(token: string): Promise<{ message: string }> {
    return this.request<{ message: string }>('/api/auth/verify-email', {
      method: 'POST',
      body: JSON.stringify({ token }),
    });
  }

  async resendVerification(): Promise<{ message: string; alreadyVerified?: boolean }> {
    return this.request<{ message: string; alreadyVerified?: boolean }>('/api/auth/resend-verification', { method: 'POST' });
  }

  /** Deployment-wide features (e.g. whether password-reset emails can be sent). */
  async getCapabilities(): Promise<{ passwordResetEmail: boolean }> {
    return this.request<{ passwordResetEmail: boolean }>('/api/auth/capabilities');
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
  async listDocuments(): Promise<{ documents: VaultDocument[]; usageBytes: number; quotaBytes: number; hiddenBytes?: number; receivedBytes?: number }> {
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
   * Uploads an .sbox Blob in chunks (each request stays under serverless body limits, ~4.5 MB).
   * The server checks the order and size of every chunk and hashes the ciphertext itself.
   */
  async uploadDocumentBinary(
    sbox: Blob,
    meta: BinaryUploadMeta,
    onProgress?: (sentBytes: number, totalBytes: number) => void
  ): Promise<{ id: string; name: string; ciphertextSize: number }> {
    const { uploadId, chunkSize, chunkCount } = await this.request<{ uploadId: string; chunkSize: number; chunkCount: number }>(
      '/api/documents/uploads',
      {
        method: 'POST',
        body: JSON.stringify({
          name: meta.name,
          wrappedKeyOwner: meta.wrappedKeyOwner,
          plaintextSize: meta.plaintextSize,
          formatVersion: meta.formatVersion,
          fileCount: meta.fileCount,
          mimeType: meta.mimeType || 'application/octet-stream',
          purpose: meta.purpose ?? 'vault',
          totalSize: sbox.size,
        }),
      }
    );
    for (let seq = 0; seq < chunkCount; seq++) {
      const part = sbox.slice(seq * chunkSize, Math.min(sbox.size, (seq + 1) * chunkSize));
      await withRetry(() =>
        this.request(`/api/documents/uploads/${uploadId}/chunks/${seq}`, {
          method: 'PUT',
          body: part,
          headers: { 'Content-Type': 'application/octet-stream' },
        })
      );
      onProgress?.(Math.min(sbox.size, (seq + 1) * chunkSize), sbox.size);
    }
    return withRetry(() => this.request(`/api/documents/uploads/${uploadId}/complete`, { method: 'POST' }));
  }

  /** Downloads a document's .sbox in chunks and returns it as one Blob. */
  async downloadDocumentBlob(docId: string, onProgress?: (receivedBytes: number, totalBytes: number) => void): Promise<Blob> {
    const id = encodeURIComponent(docId);
    const { size, chunkCount } = await this.request<{ size: number; chunkSize: number; chunkCount: number }>(`/api/documents/${id}/manifest`);
    // Raw bytes, not the response Blobs: a Blob from another realm (e.g. Node's fetch under a test
    // DOM) is not recognised by this realm's Blob constructor and would be stringified.
    const parts: ArrayBuffer[] = [];
    let received = 0;
    for (let seq = 0; seq < chunkCount; seq++) {
      const part = await withRetry(async () => (await this.request<Blob>(`/api/documents/${id}/chunks/${seq}`)).arrayBuffer());
      parts.push(part);
      received += part.byteLength;
      onProgress?.(received, size);
    }
    if (received !== size) throw new ApiError('Download was incomplete. Please try again.', 0);
    return new Blob(parts, { type: 'application/octet-stream' });
  }

  /** Moves a document that was uploaded only to be sent into the vault. */
  async keepDocument(docId: string): Promise<void> {
    await this.request(`/api/documents/${encodeURIComponent(docId)}/keep`, { method: 'POST' });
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

  // Library endpoints
  async listLibraries(): Promise<{ libraries: Library[] }> {
    return this.request('/api/libraries');
  }

  async createLibrary(name: string): Promise<Library> {
    return this.request('/api/libraries', { method: 'POST', body: JSON.stringify({ name }) });
  }

  async renameLibrary(id: string, name: string): Promise<{ id: string; name: string }> {
    return this.request(`/api/libraries/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ name }) });
  }

  async deleteLibrary(id: string): Promise<{ message: string }> {
    return this.request(`/api/libraries/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  async getLibrary(id: string): Promise<{ library: Omit<Library, 'item_count' | 'total_size' | 'collaborators'>; items: LibraryItem[] }> {
    return this.request(`/api/libraries/${encodeURIComponent(id)}`);
  }

  async addLibraryItem(
    libraryId: string,
    source: LibraryItemSource
  ): Promise<{ documentId: string; direction: string; copied: boolean; alreadyFiled: boolean }> {
    return this.request(`/api/libraries/${encodeURIComponent(libraryId)}/items`, { method: 'POST', body: JSON.stringify(source) });
  }

  async removeLibraryItem(libraryId: string, documentId: string): Promise<{ message: string }> {
    return this.request(`/api/libraries/${encodeURIComponent(libraryId)}/items/${encodeURIComponent(documentId)}`, { method: 'DELETE' });
  }
}

export const api = new ApiService();
