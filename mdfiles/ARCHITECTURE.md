# SecureBox — System Architecture

## 1. Architectural Overview

SecureBox is a full-stack document protection vault and encrypted sharing platform built with a **React 18 + Vite** frontend, an **Express 5** API server, and a **SQLite / libSQL (`@libsql/client`)** persistence layer: a local SQLite file, or a hosted Turso database when deployed on Vercel.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        Browser (Client Sandbox)                         │
│                                                                         │
│  ┌──────────────────────┐   ┌───────────────────────┐                  │
│  │   React 18 UI Layer  │   │  AuthContext           │                  │
│  │  • EncryptPanel      │◄──┤  • sessionEpoch       │                  │
│  │  • DecryptPanel      │   │  • AbortController    │                  │
│  │  • VaultPanel        │   │  • 401 Fail-Closed    │                  │
│  │  • ShareModal        │   └───────────┬───────────┘                  │
│  └──────────┬───────────┘               │                               │
│             ▼                           ▼                               │
│  ┌──────────────────────────────────────────────────┐                  │
│  │           Core Crypto & Archive Engine           │                  │
│  │  • AES-256-GCM (aesGcm.ts)  • .sbox v1/v2        │                  │
│  │  • ECDH P-256 + HKDF        • SHA-256 Hashing    │                  │
│  └──────────────────────┬───────────────────────────┘                  │
│                         │  src/services/api.ts                          │
└─────────────────────────┼───────────────────────────────────────────────┘
                          │ HTTPS / Vite Proxy (/api -> :3001)
                          │ HttpOnly Cookie + X-SecureBox-CSRF
                          ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     Express 5 API Server (server/)                      │
│                                                                         │
│  Security Headers ──► Session & CSRF Middleware ──► Rate Limiter        │
│                                                                         │
│  ┌─────────────────┐  ┌──────────────────────┐  ┌────────────────────┐ │
│  │ /api/auth       │  │ /api/documents       │  │ /api/sharing       │ │
│  │ register, login │  │ list, upload,        │  │ keypair, share,    │ │
│  │ logout, me,     │  │ download, delete     │  │ shared-with-me,    │ │
│  │ password reset  │  │ (50 MB JSON limit)   │  │ shared-by-me,      │ │
│  └────────┬────────┘  └──────────┬───────────┘  │ revoke             │ │
│           │                      │              └─────────┬──────────┘ │
│           ▼                      ▼                        ▼            │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │       SQLite / libSQL (local file in WAL mode, or Turso)         │  │
│  │       + encrypted file chunks (document_chunks, 2 MiB rows)      │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Module Boundaries

### Frontend (`src/`)
- **`src/core/crypto/`**: Pure Web Crypto (`crypto.subtle`) primitives.
  - `aesGcm.ts`: AES-256-GCM encryption/decryption with 96-bit nonces, 128-bit tags, and AAD support.
  - `keyUtils.ts`: 256-bit AES key generation, hex/raw import/export.
  - `sharingKeyUtils.ts`: ECDH P-256 keypair generation, HKDF-SHA256 derivation, and recipient-bound key wrapping/unwrapping.
  - `service.ts`: High-level encryption/decryption orchestration and universal `.sbox` v1/v2 routing.
- **`src/core/envelope/`**: Binary `.sbox` container serialization (`format.ts`, `pack.ts`, `unpack.ts`, `archiveEnvelope.ts`, `errors.ts`).
- **`src/core/archive/`**: Multi-file manifest creation, path sanitization, deduplication (`archiveService.ts`), and ZIP restoration (`zipRestore.ts`).
- **`src/core/hashing/`**: SHA-256 digest calculation (`sha256.ts`) and comparison (`compare.ts`).
- **`src/services/api.ts`**: Typed HTTP client with CSRF header injection, abort signal support, and `401` session teardown callbacks.
- **`src/ui/`**: React components (`EncryptPanel.tsx`, `DecryptPanel.tsx`, `VaultPanel.tsx`, `ShareModal.tsx`, `SendDecryptionKeyModal.tsx`, `AuthModal.tsx`) and `AuthContext.tsx`.

### Backend (`server/`)
- **`server/app.ts`**: Express 5 app factory (`createApp`), security headers (CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, conditional HSTS), `Cache-Control: no-store` on `/api`, JSON body limit (`50mb`), the protected maintenance endpoint (`GET /api/cron/retention`), JSON 404s for unknown API routes, and static `dist/` serving in production (not on Vercel, whose CDN serves `dist/`).
- **`server/index.ts`**: Starts the long-running server and the hourly cleanup sweeper; re-exports `createApp`.
- **`api/index.ts`**: Vercel serverless entry; exports `createApp()` for every `/api/*` request (see `vercel.json`).
- **`server/db.ts`**: Async database layer over `@libsql/client` (`DATABASE_URL`/`DATABASE_AUTH_TOKEN`, else a local file at `DATABASE_PATH`). Local files use WAL and `foreign_keys = ON` on a single connection; transactions are interactive libSQL transactions. Creates and migrates the schema on first use.
- **`server/blobstore.ts`**: Stores encrypted `.sbox` bytes as 2 MiB rows in `document_chunks`; reads documents saved as files by older versions.
- **`server/retention.ts`**: Soft delete, restore points, quota checks, share expiry, and `runMaintenance` (purges, expired shares, send-only files, unfinished uploads, expired sessions and rate-limit counters).
- **`server/crypto.ts`**: Server-side PBKDF2-SHA512 password hashing (600,000 iterations), random token generation, and SHA-256 token hashing.
- **`server/middleware.ts`**: `sessionMiddleware`, `requireAuth`, `requireCsrf`, and rate limiters (in memory, or in the `rate_limits` table on serverless).
- **`server/routes/`**: Modular routers for `auth.ts`, `documents.ts`, `sharing.ts`, `recovery.ts`, and `libraries.ts`.

---

## 3. Binary Envelope Formats (`.sbox`)

### `.sbox` v1 (Single File)
| Offset | Length | Type | Description |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 bytes | ASCII | Magic bytes: `"SBOX"` (`0x53 0x42 0x4F 0x58`) |
| `4` | 1 byte | `uint8` | Version: `0x01` |
| `5` | 1 byte | `uint8` | Algorithm: `0x01` (AES-256-GCM) |
| `6` | 1 byte | `uint8` | Nonce length: `0x0C` (12 bytes) |
| `7..18` | 12 bytes | `bytes` | Cryptographically secure random nonce (IV) |
| `19..20` | 2 bytes | `uint16 BE` | Metadata byte length `M` (max 4096 bytes) |
| `21..N` | `M` bytes | UTF-8 JSON | Metadata (`{ originalName, mimeType, size, createdAt }`) — **bound as AAD** |
| `N+1..` | Variable | `bytes` | Ciphertext + 128-bit AES-GCM authentication tag |

### `.sbox` v2 (Multi-File Archive)
| Offset | Length | Type | Description |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 bytes | ASCII | Magic bytes: `"SBOX"` (`0x53 0x42 0x4F 0x58`) |
| `4` | 1 byte | `uint8` | Version: `0x02` |
| `5` | 1 byte | `uint8` | Algorithm: `0x01` (AES-256-GCM) |
| `6` | 1 byte | `uint8` | Nonce length: `0x0C` (12 bytes) |
| `7..18` | 12 bytes | `bytes` | Cryptographically secure random nonce (IV) |
| `19..22` | 4 bytes | `uint32 BE` | Manifest byte length `M` (max 1 MiB) |
| `23..N` | `M` bytes | UTF-8 JSON | Manifest (`version`, `archiveName`, `fileCount`, `totalPlaintextSize`, `files`) — **bound as AAD** |
| `N+1..` | Variable | `bytes` | Concatenated file payloads + 128-bit AES-GCM authentication tag |

---

## 4. Database Schema & API Surface

### Main Tables (`server/db.ts`)
1. `users`: Account identity, PBKDF2-SHA512 hash + salt, role, `storage_quota_bytes` (default 25 MiB, `USER_STORAGE_QUOTA_BYTES`).
2. `user_keypairs`: Per-user ECDH P-256 public JWK, private key material, and `key_version`.
3. `sessions`: SHA-256 hashed 256-bit session tokens, `csrf_token`, expiration, IP, and User-Agent.
4. `password_resets`: Single-use hashed reset tokens with expiry.
5. `documents`: Document metadata, `storage_path` (`db:` for chunked storage), `sha256_ciphertext`, `wrapped_key_owner`, `share_only` (uploaded only to be sent), and soft-delete/archive columns.
6. `document_shares`: Recipient-bound `wrapped_key_recipient`, `ephemeral_public_key_jwk`, `permission`, `status` (`active`/`revoked`/`expired`), and `expires_at` (7 days after creation).
7. `audit_logs`: Security/access audit trail for auth, document, sharing and recovery actions.
8. `document_chunks`: Encrypted file bytes, 2 MiB per row (`document_id`, `seq`).
9. `pending_uploads`: Chunked uploads in progress (reserved size, next expected piece).
10. `rate_limits`: Rate-limit counters shared across serverless instances.

Also: `user_keypair_history`, `recovery_kits`, `vault_archives` (key rotation, recovery and restore points), and `server_secrets` (server-side secret for stable decoy sign-in parameters).

- `libraries` / `library_items`: Per-user folders of documents the user owns. An item records `direction` (`own`/`sent`/`received`) and `counterpart_id`. A received file is filed as a copy (`documents.copied_from` = the sender's document id) whose key the browser re-wraps under the recipient's KEK, so it outlives the share. Removing an item or a library never deletes a document.

### REST Endpoints
- **Auth (`/api/auth`)**: `POST /register`, `POST /login`, `POST /logout`, `GET /me`, `POST /forgot-password`, `POST /reset-password`
- **Documents (`/api/documents`)**: `GET /`, `POST /` (legacy JSON), `POST /upload` (single streaming request, self-hosted), chunked upload `POST /uploads` → `PUT /uploads/:id/chunks/:seq` → `POST /uploads/:id/complete`, chunked download `GET /:id/manifest` + `GET /:id/chunks/:seq`, `GET /:id/download`, `POST /:id/keep`, `PATCH /:id/wrapped-key`, `DELETE /:id`, `GET /deleted`, `POST /:id/restore`
- **Sharing (`/api/sharing`)**: `GET /public-key/:username`, `POST /keypair`, `GET /keypair`, `POST /share`, `GET /shared-with-me`, `GET /shared-by-me`, `POST /revoke`
- **Libraries (`/api/libraries`)**: `GET /`, `POST /`, `GET /:id`, `PATCH /:id`, `DELETE /:id`, `POST /:id/items` (`{ documentId }`, a sent `{ shareId }`, or a received `{ shareId, wrappedKeyOwner, removeShare? }` that copies the file into the caller's storage), `DELETE /:id/items/:documentId`
- **Health**: `GET /api/health`
- **Maintenance**: `GET /api/cron/retention` (requires `Authorization: Bearer $CRON_SECRET`)

---

## 5. Resolved Architectural Gaps

The gaps identified in the Implementation Plan have all been closed:

1. **Key Custody (Stage 1):** `wrapped_key_owner` in `documents` and `encrypted_private_key` in `user_keypairs` are wrapped client-side with a user-derived KEK before upload; the server stores only authenticated ciphertext.
2. **Audit Log Pipeline (Stage 2):** Auth, document, sharing and recovery routes write sanitized events to `audit_logs` via `server/audit.ts`.
3. **Production ESM `__dirname` (Stage 2):** `server/app.ts` derives its directory from `fileURLToPath(import.meta.url)`.
