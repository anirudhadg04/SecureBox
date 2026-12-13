# SecureBox — Features List

This document catalogs all **implemented features** in SecureBox today and the completed staged roadmap.

---

## 1. Implemented Features

### A. Client-Side Authenticated Encryption (`.sbox` v1)
- **AES-256-GCM Encryption:** Encrypts individual files directly in the browser using `window.crypto.subtle` with 256-bit keys and 128-bit authentication tags (`src/core/crypto/aesGcm.ts`).
- **Fresh 96-Bit Nonces:** Generates a cryptographically random 12-byte IV via `crypto.getRandomValues` for every encryption operation.
- **AAD-Bound Metadata:** Binds file metadata (`originalName`, `mimeType`, `size`, `createdAt`) as Additional Authenticated Data (AAD) so metadata tampering causes immediate decryption failure.
- **Custom Binary Envelope (`.sbox` v1):** Packs magic bytes (`"SBOX"`), format version (`0x01`), algorithm ID, nonce, metadata length, metadata JSON, and ciphertext+tag (`src/core/envelope/pack.ts`, `src/core/envelope/unpack.ts`).

### B. Multi-File Encrypted Archives (`.sbox` v2)
- **Folder & Batch Packaging:** Bundles multiple files into a single `.sbox` v2 container (`src/core/archive/archiveService.ts`, `src/core/envelope/archiveEnvelope.ts`).
- **Path Traversal Defense:** Sanitizes relative file paths (stripping `..`, leading slashes, and drive letters) before packing.
- **Collision & Case-Folding Deduplication:** Safely deduplicates colliding filenames (including NTFS case-insensitive collisions) during packing and restoration.
- **Per-File SHA-256 Verification:** Computes and stores per-file SHA-256 digests in the AAD-bound archive manifest and verifies every entry on decryption.
- **ZIP Archive Restoration:** Restores verified multi-file archives into a clean, downloadable ZIP bundle (`src/core/archive/zipRestore.ts`) via `jszip`.

### C. Cryptographic Integrity & Hashing Engine
- **SHA-256 Digest Generation:** Computes canonical lowercase hex SHA-256 fingerprints (`src/core/hashing/sha256.ts`).
- **Constant-Time / Canonical Comparison:** Compares file hashes side-by-side to verify file equality without leaking plaintext (`src/core/hashing/compare.ts`).

### D. Cross-Account Asymmetric Key Sharing
- **ECDH P-256 + HKDF-SHA256 Key Wrapping:** Wraps document AES-256 keys to a specific recipient's NIST P-256 public key using ephemeral ECDH keypairs and context-bound HKDF (`doc:<id>:recipient:<userId>:v1`) (`src/core/crypto/sharingKeyUtils.ts`).
- **Share & Revoke Workflows:** Document owners can share documents by recipient username, view outbound/inbound shares, and revoke active shares (`server/routes/sharing.ts`, `src/ui/components/ShareModal.tsx`).
- **Libraries:** Per-user folders ("projects") for the files people exchange. Either side of a share can file it: the sender files their own document (a send-only upload moves into the vault), and the recipient files a copy stored in their own storage, with the key re-wrapped in the browser under their KEK, so it stays after the share expires. Libraries list the people their files were exchanged with (`server/routes/libraries.ts`, `src/ui/components/LibrariesPanel.tsx`, `src/ui/components/AddToLibraryModal.tsx`).
- **Direct Key Transfer Modal:** Dedicated workflow for sending/receiving decryption keys (`src/ui/components/SendDecryptionKeyModal.tsx`).

### E. Authentication, Session Hardening & Vault Storage
- **Password Hashing:** Server-side PBKDF2-SHA512 with 600,000 iterations, 32-byte random salts, and timing-safe comparison (`server/crypto.ts`).
- **Opaque Session Cookies:** 256-bit random session tokens stored as SHA-256 hashes in SQLite (`sessions` table), delivered via `HttpOnly`, `SameSite=Strict` cookies (`server/routes/auth.ts`).
- **CSRF Protection:** Enforces `X-SecureBox-CSRF` custom header validation against the session's CSRF token on mutating requests (`server/middleware.ts`).
- **Rate Limiting:** In-memory rate limiting on authentication endpoints (`/api/auth/*`).
- **Fail-Closed Session Teardown:** `sessionEpoch`-keyed React component remounting, in-flight `AbortController` cancellation, automatic teardown on `401`, and `popstate`/`pageshow` back-forward cache re-validation (`src/ui/context/AuthContext.tsx`).
- **Encrypted Vault Persistence:** Stores encrypted `.sbox` blobs on disk with SHA-256 ciphertext verification, per-user storage quotas, and SQLite WAL metadata (`server/db.ts`, `server/routes/documents.ts`, `src/ui/components/VaultPanel.tsx`).

---

## 2. Completed Roadmap

> All four stages of [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) are complete. Details and acceptance criteria are kept there for reference.

- **Stage 1 — True Zero-Knowledge Key Custody (done):** `wrapped_key_owner` and `encrypted_private_key` are wrapped client-side with a passphrase-derived Key Encryption Key (KEK); no raw AES key or plaintext private JWK reaches the backend.
- **Stage 2 — Audit Logging & Server Hardening (done):** `audit_logs` is populated on auth, document, sharing and recovery operations (`server/audit.ts`); the dev reset-token preview requires a non-production `NODE_ENV` plus `SECUREBOX_DEV_RESET_PREVIEW=true`; the rate limiter sweeps and evicts entries; ESM `__dirname` is derived from `import.meta.url`.
- **Stage 3 — Frontend & Performance Polish (done):** `0`-byte files are handled correctly, base64 conversion is chunked and linear-time, and logout teardown is tested against a live server.
- **Stage 4 — Key Lifecycle, Recovery & Compliance (done):** Sharing-key rotation (`key_version` with history), recovery kits (single code or M-of-N Shamir shares), chunked encryption and upload for large files, and WCAG 2.1 AA accessibility tests (`tests/a11y/`).
