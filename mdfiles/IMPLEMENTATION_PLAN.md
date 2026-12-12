# SecureBox — Staged Implementation Plan

> **Status: complete.** All four stages below are implemented and covered by the test suite (`npx tsc --noEmit` and `npx vitest run` pass). This document is kept as a record of the scope and acceptance criteria.

This plan broke down the security hardening, correctness fixes, and feature upgrades into **4 sequential stages**. Each stage has clear scope, target files, acceptance criteria, and verification commands.

---

## Stage 1: True Zero-Knowledge Key Custody (Critical Security Fix) — ✅ Done

**Goal:** Eliminate plaintext key storage on the server so that a compromised database or server memory dump cannot decrypt any user documents or unwrap shared keys.

### Tasks
1. **Client-Side Master Key Derivation (KEK):**
   - Derive a 256-bit Key Encryption Key (KEK) in the browser from the user's passphrase/vault secret using `PBKDF2-SHA-256` or `HKDF` with a per-user salt.
   - Keep the KEK in memory inside `AuthContext` (`src/ui/context/AuthContext.tsx`) and wipe it on `sessionEpoch` increment / logout / `401`. (Superseded: it is now also kept as a non-extractable key in IndexedDB for the browser session; see SECURITY.md, "Session unlock".)
2. **Encrypt ECDH Private Key Before Upload:**
   - Update `src/core/crypto/sharingKeyUtils.ts` and `src/ui/context/AuthContext.tsx` so the user's ECDH P-256 private JWK is encrypted with AES-256-GCM using the client-side KEK (producing `{ iv, ciphertext }`) before calling `POST /api/sharing/keypair`.
   - On login / `GET /api/sharing/keypair`, unwrap the private key locally using the KEK.
3. **Wrap Owner Document Keys Before Upload:**
   - Update `src/ui/components/EncryptPanel.tsx` and `src/ui/components/VaultPanel.tsx` so `wrappedKeyOwner` is encrypted with the user's KEK (or ECDH public key) prior to `POST /api/documents`.
   - Never send raw hex AES keys in `wrappedKeyOwner`.
4. **Password Reset & Key Rotation Implications:**
   - Document and handle the zero-knowledge constraint on `POST /api/auth/reset-password`: resetting a login password without the old passphrase must warn the user or require a recovery key (prepared in Stage 4).

### Acceptance Criteria
- Inspecting `documents.wrapped_key_owner` and `user_keypairs.encrypted_private_key` in `securebox.db` shows only authenticated ciphertext blobs, never raw hex keys or plaintext JWK fields (`"d":`).
- `npx tsc --noEmit` and `npx vitest run` pass with new unit/integration tests verifying wrapped key storage.

---

## Stage 2: Audit Logging & Backend Hardening — ✅ Done

**Goal:** Implement full auditability and resolve high/medium server-side operational risks.

### Tasks
1. **Populate `audit_logs` Table (`server/db.ts`, `server/routes/*.ts`):**
   - Create a small helper (e.g., `recordAuditLog(db, event)`) that records `user_id`, `action`, `resource_type`, `resource_id`, `ip_address`, `status`, and sanitized `details` (never logging keys, passwords, or tokens).
   - Instrument `auth.ts` (register, login success/failure, logout, password reset), `documents.ts` (upload, download, delete), and `sharing.ts` (keypair publish, share, revoke).
2. **Gate Dev Password-Reset Token Exposure (`server/routes/auth.ts`):**
   - Ensure reset tokens are never returned in HTTP responses when `NODE_ENV === 'production'` (and gate dev-only preview behind an explicit flag).
3. **Bound In-Memory Rate Limiter (`server/middleware.ts`):**
   - Add periodic cleanup / max-entry eviction to `authLimiter` so long-running servers cannot suffer unbounded memory growth under IP-spraying traffic.
4. **Fix ESM `__dirname` in Production Static Serving (`server/index.ts`):**
   - Replace `__dirname` with `path.dirname(fileURLToPath(import.meta.url))` so `NODE_ENV=production` works cleanly under `"type": "module"`.

### Acceptance Criteria
- Every auth, document, and sharing action inserts a corresponding row into `audit_logs`.
- Rate limiter evicts expired entries deterministically.
- `NODE_ENV=production node ...` or `tsx server/index.ts` serves `dist/` without `ReferenceError: __dirname is not defined`.

---

## Stage 3: Frontend Correctness, Performance & Test Fidelity — ✅ Done

**Goal:** Fix edge-case UI bugs, optimize binary-to-base64 handling, and strengthen test coverage.

### Tasks
1. **Fix `0`-Byte Plaintext Size Check:**
   - Update `src/ui/components/EncryptPanel.tsx` and `src/ui/components/SendDecryptionKeyModal.tsx` to check `typeof plaintextSize === 'number'` (or `!== undefined && !== null`) instead of truthiness (`if (plaintextSize)`), ensuring empty `0`-byte files are handled accurately.
2. **Optimize Base64 Encoding/Decoding (`src/core/`, `src/services/api.ts`):**
   - Replace byte-by-byte string concatenation loops with chunked `String.fromCharCode(...chunk)` or `FileReader` / `Response` arrayBuffer conversion to avoid O(n^2) string pressure on multi-megabyte `.sbox` payloads.
3. **Real Integration Tests for Session Teardown (`tests/security/logoutTeardown.test.ts`):**
   - Supplement or replace mock-only assertions with tests exercising real `AuthContext` / `api.ts` `sessionEpoch` invalidation and `AbortController` cancellation.

### Acceptance Criteria
- `0`-byte files encrypt, upload, and decrypt cleanly with accurate metadata.
- Multi-megabyte `.sbox` encoding completes without call-stack overflow or noticeable UI lag.
- All Vitest suites pass (`npx vitest run`).

---

## Stage 4: Key Lifecycle, Recovery & Compliance Readiness — ✅ Done

**Goal:** Prepare SecureBox for institutional, enterprise, and public-sector deployments.

### Tasks
1. **Key Rotation (`key_version`):**
   - Support generating a new ECDH P-256 keypair (`key_version + 1`), re-wrapping active owner/shared keys, and marking older key versions retired.
2. **Optional Recovery Kit (Shamir's Secret Sharing / Paper Recovery Key):**
   - Allow users to export an offline recovery code or M-of-N shares to recover their KEK if their passphrase is forgotten.
3. **Streaming / Chunked Encryption:**
   - Support chunked AES-256-GCM encryption for files exceeding the current 50 MB JSON body limit using `multipart/form-data` or binary streaming uploads.
4. **Accessibility & Documentation Sync:**
   - Audit UI panels for WCAG 2.1 AA keyboard navigation, focus management, and contrast compliance.
   - Update `SECURITY.md` and `README.md` with any newly introduced recovery and rotation guarantees.

### Acceptance Criteria
- Key rotation preserves access to existing vault documents while issuing new shares under the updated `key_version`.
- Accessibility checks pass across all core panels (`EncryptPanel`, `DecryptPanel`, `VaultPanel`, `ShareModal`).
