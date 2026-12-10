# SecureBox Security Specification & Threat Model

## 1. Executive Summary & Philosophy
**SecureBox** is a privacy-first, zero-knowledge document protection vault and encrypted sharing platform. The core architectural tenet of SecureBox is that **data confidentiality and integrity do not depend on trusting the server or database**. Plaintext documents and raw decryption keys are never transmitted over the network or stored unencrypted on the backend.

---

## 2. Cryptographic Architecture

### A. Document Encryption (.sbox v1, v2 and v3 formats)
- **Algorithm**: Authenticated AES-256-GCM (`crypto.subtle`) via the native browser Web Crypto API.
- **Nonce Generation**: 96-bit cryptographically secure random initialization vector (`crypto.getRandomValues`) freshly generated for every encryption operation. Nonces are never reused.
- **Authentication**: 128-bit authentication tag appended to the ciphertext.
- **Associated Data Binding (AAD)**: Archive manifests and document metadata are serialized into UTF-8 JSON and passed as Additional Authenticated Data (`additionalData`) to AES-GCM. Any modification or tampering with metadata immediately fails cryptographic authentication before plaintext buffers are released.
- **Integrity Fingerprints**: Every file in a multi-file collection archive is independently hashed using SHA-256 (`crypto.subtle.digest`) and verified upon decryption.
- **Chunked large files (v3)**: Single files of 32 MiB or more are split into 4 MiB chunks, each its own AES-256-GCM message. Chunk *i* uses nonce `prefix (8 random bytes) || uint32(i)` and AAD `header || uint32(i) || final-flag`, so the whole header (including metadata), each chunk's position, and the end of the stream are all authenticated. Reordered, duplicated, dropped, truncated or appended chunks fail decryption, and the total length must match the authenticated size exactly. Only one chunk is held in memory at a time, and uploads stream to the server as raw binary (no base64, no 50 MB JSON limit), bounded by the user's storage quota.

### B. Recipient-Bound Asymmetric Sharing (ECDH P-256 + HKDF + AES-GCM)
- **Key Agreement**: NIST P-256 Elliptic Curve Diffie-Hellman (ECDH) via Web Crypto.
- **Protocol**:
  1. The recipient publishes their verified ECDH public key (JWK format) to the SecureBox server.
  2. When User A shares a document with User B, User A generates an ephemeral P-256 keypair in the browser.
  3. User A computes the ECDH shared secret between the ephemeral private key and User B's public key.
  4. User A derives a 256-bit AES-GCM wrapping key via HKDF (SHA-256) bound cryptographically to contextual metadata (`doc:<id>:recipient:<userId>:v1`).
  5. The document's raw 256-bit AES key is encrypted/wrapped and uploaded alongside the ephemeral public key.
  6. Only User B's private key can unwrap the decryption key. The server never learns the raw document key.
- **Key versions**: Each share records the recipient key version it was wrapped to (`recipient_key_version`). The server refuses a share whose stated version is not the recipient's current one, so a sender can never wrap to a key the recipient has already retired.

### C. Vault Key (KEK) Custody
- The vault Key Encryption Key is derived in the browser with PBKDF2-SHA256 (600,000 iterations) from the account password and the immutable user ID. It never leaves the browser and is wiped on logout, session expiry or account switch.
- **Session unlock**: once unlocked, the KEK is kept as a *non-extractable* `CryptoKey` in IndexedDB so a page reload does not ask for the password again. "Non-extractable" only stops page script from exporting the key; the browser still writes the key material into the profile's IndexedDB files on disk, so anyone who can copy the profile while a record exists can use it offline. Limits on that exposure:
  - **Opt-out**: "Stay unlocked when I refresh" (Security & recovery, per browser, on by default). Off means the key is never written to disk and any stored copy is deleted immediately; reloads then ask for the password.
  - The record carries a 15-minute idle deadline (pushed forward by activity) and a 12-hour absolute lifetime from unlock that activity never extends. Both are enforced by our code only, so they limit reuse by the app, not a disk-level attacker.
  - It is deleted on logout, on "Lock" (which also locks every other open tab via `BroadcastChannel`), whenever the server reports no live session, and when an expired record is found.
  - A `sessionStorage` marker makes a fresh browser start delete the record on first load. A tab without the marker first asks other open tabs (`BroadcastChannel`, 300 ms) whether one currently has the vault unlocked; only then does it reuse the key, so opening a second tab does not lock the first one out of reloads. Only same-origin script can answer, and it could use the key anyway. Browsers that *restore the previous session* also restore `sessionStorage`, so after such a restart within the deadlines the vault can reopen without the password; a crash leaves the record on disk until SecureBox is next opened (it is unusable by the app after the deadlines).
  - An idle lock only locks the tab that went idle (the user may be active in another); it deletes the stored key only once its deadline has passed.
  - XSS exposure is unchanged: injected script could already use the in-memory key.
- **Recovery code**: issued at sign-up (and on unlock for accounts without one), because an email password reset cannot unseal a zero-knowledge vault. A new kit is stored *unconfirmed* and is shown as active only after the user confirms storing the code (`POST /api/recovery/kit/confirm`, bound to that exact sealed KEK so a stale tab cannot confirm a newer kit). Automatic issuing uses `PUT /api/recovery/kit` with `ifAbsent`, checked in one transaction: a confirmed kit, or an unconfirmed one younger than 10 minutes, is never overwritten, so two tabs can never each show a different code. An unconfirmed kit older than that is treated as abandoned and replaced on a later unlock. The code is a second secret that opens the vault together with account access; the optional `.txt` download leaves it in plain text wherever it is saved.
- **No recovery code**: the vault can still be moved to the new password by entering the *previous* password once (it is checked against the stored keys before anything changes, and a recovery code is issued in the same atomic re-key). Accounts that have no kit get one issued the next time they unlock.
- **Last resort**: if neither the previous password nor a code is available, the data is cryptographically unrecoverable by design. `POST /api/recovery/reset-vault` (current password + the phrase `DELETE MY VAULT`, rate-limited, audited) deletes only the caller's own documents, the incoming shares wrapped to the lost key, the keypair history and the kit, so the account can start a new, empty vault.
- Every stored secret is an AES-256-GCM envelope under the KEK, bound by AAD to its purpose and owner: document owner keys (`SecureBox:OwnerDocKey:v1:<userId>`) and ECDH private keys (`SecureBox:PrivateJwk:v1:<userId>`). The server validates the envelope shape (strict base64, 12-byte IV, at least 16 bytes of ciphertext) and refuses anything else, including raw hex keys and plaintext JWKs.
- A password that cannot open the stored keys does **not** mark the vault as unlocked; the UI reports the mismatch and points to the recovery kit.

### D. Sharing Key Rotation
- A user can rotate their ECDH P-256 sharing keypair at any time (`POST /api/sharing/keypair/rotate`). In one transaction the server moves the current keypair (still KEK-encrypted) into `user_keypair_history` as retired, installs the new keypair as `key_version + 1`, and applies the client's re-wrapped copies of every active incoming share.
- Re-wrapping happens in the browser: each share's document key is unwrapped with the old private key and wrapped again to the new public key. The server never sees a document key.
- **Guarantee**: rotation never makes a document unreadable. Shares the client could not re-wrap keep their old version and remain openable through the retired key, which the client fetches from history and decrypts with the KEK. New shares bind to the new version.
- The public key can only change through rotation: re-publishing a *different* public key via `POST /api/sharing/keypair` is refused with `409`, so shares can never be silently orphaned. Rotation also requires the caller's expected current version, so two sessions cannot race each other.

### E. Offline Recovery Kit
- **Purpose**: let a user who forgets their password (and resets it) regain access to their vault, without the server ever being able to do so on its own.
- **Construction**: the browser generates a random 160-bit recovery secret *R*, derives a recovery key `HKDF-SHA256(R, salt="SecureBox:Recovery:v1", info=userId)`, and seals the raw KEK under it (AAD `SecureBox:RecoveryKek:v1:<userId>`). Only that sealed blob is stored (`recovery_kits`). *R* is shown once, either as a single code (`SBRC-...`, Crockford Base32 with a checksum) or split with **Shamir's Secret Sharing over GF(256)** into *N* shares, any *M* of which reconstruct *R* (`SBRS-<M>-<n>-<kit tag>-...`). Fewer than *M* shares reveal nothing about *R*.
- **Creation** requires re-entering the account password. The server confirms it (`POST /api/auth/verify-password`) and the client checks that it reproduces the KEK actually protecting the vault, so a kit can never escrow the wrong key.
- **Recovery** (after a password reset): the client first verifies the *new* password with the server, so a typo can never re-wrap the vault under a key nobody can reproduce. It then opens the old KEK with *R* and re-wraps the sharing private key, every retired key, and every document owner key under the new password's KEK, submitting them in one atomic `POST /api/recovery/rekey`, which also verifies the current account password server-side, so a stolen session alone cannot overwrite the vault's keys. That request must cover exactly the user's documents and retired keys, or nothing changes. The old kit is discarded in the same transaction (it seals the old KEK) and a replacement kit of the same shape is issued (unconfirmed until the user confirms it).
- **What the server holds**: only `wrapped_kek`. Without *R* (or *M* shares) it cannot recover the KEK, so a database compromise still exposes no keys. Treat the code or shares like the password itself: anyone holding them *and* access to the account can unlock the vault.

---

## 3. Security Guarantees and Limits (Stage 4)
| Guarantee | Limit |
|---|---|
| Key rotation preserves access to every existing share and binds new shares to the new key version. | Retired private keys are kept (encrypted) so old shares stay readable, so rotation is not a revocation of a *compromised* old key. To cut off a leaked key, also revoke and re-issue the affected shares. |
| A recovery kit restores the vault after a password reset; the server alone cannot. | Without a kit, a forgotten password still means permanent loss of the vault keys. Kits must be created before they are needed. |
| Recovery re-keys atomically and fails closed on any mismatch. | An attacker with an active session *and* the recovery secret can re-key the vault, just as they could with the password. |
| Single files of any size up to the storage quota encrypt in constant memory (v3) and upload as a binary stream. | Multi-file archives (v2) are still built in memory; very large collections should be split. |

---

## 4. Accessibility (WCAG 2.1 AA)
- Every core panel (`EncryptPanel`, `DecryptPanel`, `VaultPanel`, `ShareModal`, `SendDecryptionKeyModal`, `AuthModal`, and the key security & recovery panel) is checked automatically with **axe-core** against WCAG 2.0/2.1 A and AA rules (`tests/a11y/panels.a11y.test.ts`).
- Colour contrast is verified from the real design tokens: text at least 4.5:1 on every app background, including the darkest page gradient stop, and the focus indicator at least 3:1 (`tests/a11y/contrast.test.ts`).
- Modal dialogs move focus inside on open, trap Tab and Shift+Tab, close on Escape, and return focus to the control that opened them. All inputs have programmatic labels, and form fields and the search box show a visible focus ring.

---

## 5. OWASP Top 10:2025 Risk Mitigation Mapping

| OWASP Risk Category | SecureBox Security Control Implementation |
|---|---|
| **A01: Broken Access Control** | • Deny-by-default server-side authorization on all routes.<br>• Strict object-level access control queries preventing IDOR/BOLA.<br>• Cascade database foreign keys removing orphaned access grants upon deletion. |
| **A02: Cryptographic Failures** | • Client-side authenticated AES-256-GCM with fresh nonces.<br>• Recipient-bound ECDH key agreement with HKDF context binding.<br>• No raw keys in URLs, database columns, or server logs. |
| **A03: Injection** | • Parameterized SQL queries using `better-sqlite3` prepared statements.<br>• Strict input validation on usernames, emails, and numeric manifest bounds. |
| **A04: Insecure Design** | • Zero-knowledge threat model: compromised backend database exposes only encrypted `.sbox` ciphertext and wrapped keys. |
| **A05: Security Misconfiguration** | • Security headers enabled (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`).<br>• Local development database and uploaded documents excluded from Git via `.gitignore`. |
| **A06: Vulnerable and Outdated Components** | • Regular dependency audit and zero vulnerable runtime packages in the core crypto pipeline. |
| **A07: Identification and Authentication Failures** | • Passwords hashed with PBKDF2-SHA512 (600,000 iterations, 32-byte salts).<br>• Generic authentication error messages to prevent account enumeration.<br>• Timing-safe password verification comparisons.<br>• In-memory rate limiting on `/api/auth/*` (10 requests/min).<br>• 256-bit secure session tokens stored as SHA-256 hashes.<br>• `HttpOnly`, `SameSite=Strict` cookies with anti-CSRF token verification (`X-SecureBox-CSRF`). |
| **A08: Software and Data Integrity Failures** | • Archive manifest contiguous range validation, NTFS case-folding deduplication, and SHA-256 digest checks preventing tampering. |
| **A09: Security Logging and Alerting Failures** | • Structured audit log table recording access and administrative events without logging sensitive keys or payloads.<br>• Key rotation, recovery-kit creation and deletion, re-key, password verification and binary uploads are all audited. |
| **A10: Mishandling of Exceptional Conditions** | • Strict typed envelope errors (`InvalidMagicBytesError`, `ArchiveIntegrityMismatchError`) failing closed and releasing no unauthenticated plaintext. |

---

## 6. Local Deployment Instructions

1. **Install Dependencies**:
   ```bash
   npm install
   ```

2. **Configure Environment Variables**:
   Copy the example environment configuration:
   ```bash
   cp .env.example .env
   ```

3. **Run Automated Test Suite**:
   ```bash
   npm test
   ```

4. **Build Production Bundle**:
   ```bash
   npm run build
   ```

5. **Start Local Development Server**:
   ```bash
   # Starts Vite frontend
   npm run dev
   ```

---

## 7. Trust Model & DigiLocker Comparison
SecureBox provides client-side zero-knowledge document encryption and recipient-bound key delivery. 
- In contrast to services like DigiLocker (which serve as state-authorized identity repositories relying on centralized server verification and mobile OTPs), SecureBox operates under a cryptographic zero-knowledge trust model. 
- **Limitation**: SecureBox cannot recover a document on a user's behalf. A user who forgets their password can recover their vault only with a recovery kit (code or M-of-N shares) they created beforehand. Standalone `.sbox` files shared outside the vault still require their own document key.
