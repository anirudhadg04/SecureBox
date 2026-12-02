# SecureBox

> **Privacy-first document protection vault with client-side authenticated AES-256-GCM encryption, multi-file `.sbox` archives, SHA-256 integrity verification, and recipient-bound ECDH P-256 sharing.**

SecureBox is a full-stack web application designed to give users cryptographic control over sensitive documents and multi-file collections. Encryption, decryption, archive packaging, and asymmetric key wrapping run in the browser via the native W3C Web Crypto API (`crypto.subtle`), paired with an Express 5 + SQLite backend for encrypted vault persistence and cross-account sharing.

> **Security Note:** SecureBox is under active staged development. See [mdfiles/IMPLEMENTATION_PLAN.md](./mdfiles/IMPLEMENTATION_PLAN.md) for current hardening stages (including Stage 1 client-side KEK wrapping of stored owner/private keys) and [SECURITY.md](./SECURITY.md) for the threat model.

---

## 1. Documentation Index

- **[Features List](./mdfiles/FEATURES.md)** — Implemented capabilities and staged roadmap
- **[System Architecture](./mdfiles/ARCHITECTURE.md)** — Component boundaries, `.sbox` binary specs, DB schema, and API surface
- **[Implementation Plan](./mdfiles/IMPLEMENTATION_PLAN.md)** — 4-stage execution roadmap with acceptance criteria
- **[Security Specification](./SECURITY.md)** — Threat model, OWASP Top 10 mapping, and cryptographic details

---

## 2. Architecture Overview

```
[ React 18 + Vite UI ]  (Web Crypto API: AES-256-GCM, ECDH P-256, HKDF, SHA-256)
          │
          │  /api/* (Vite Proxy -> :3001)
          │  HttpOnly SameSite=Strict Cookie + X-SecureBox-CSRF Header
          ▼
[ Express 5 API Server ] (Auth, Rate Limiting, CSRF, Quota & Access Control)
          │
          ▼
[ SQLite (WAL) + data/ ] (Users, Sessions, Keypairs, Documents, Shares, Audit Schema)
```

### Key Modules
- **`src/core/crypto/`**: AES-256-GCM encryption/decryption (`aesGcm.ts`), 256-bit key utilities (`keyUtils.ts`), ECDH P-256 + HKDF-SHA256 key wrapping (`sharingKeyUtils.ts`), and high-level `.sbox` routing (`service.ts`).
- **`src/core/envelope/`**: Binary `.sbox` v1 (single-file) and v2 (archive) packing, unpacking, and strict bounds validation.
- **`src/core/archive/`**: Multi-file packaging, path traversal sanitization, NTFS case-folding deduplication, per-file SHA-256 verification, and ZIP restoration.
- **`src/core/hashing/`**: Canonical SHA-256 digest generation and comparison.
- **`src/ui/`**: Glassmorphic React UI with `AuthContext` (`sessionEpoch`-based fail-closed teardown, `AbortController` cancellation, and `401` auto-logout).
- **`server/`**: Express 5 backend (`index.ts`), `better-sqlite3` WAL database (`db.ts`), PBKDF2-SHA512 auth (`crypto.ts`), CSRF/rate-limit middleware (`middleware.ts`), and modular routes (`auth.ts`, `documents.ts`, `sharing.ts`).

---

## 3. Binary Envelope Specifications (`.sbox`)

### Single-File Container (`.sbox` v1)
| Offset | Length | Type | Description |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 bytes | ASCII | Magic Bytes: `"SBOX"` (`0x53, 0x42, 0x4F, 0x58`) |
| `4` | 1 byte | `uint8` | Format Version (`0x01`) |
| `5` | 1 byte | `uint8` | Algorithm Identifier (`0x01` = AES-256-GCM) |
| `6` | 1 byte | `uint8` | Nonce Length (`0x0C` = 12 bytes) |
| `7..18` | 12 bytes | `bytes` | Cryptographically Secure 96-bit Nonce (IV) |
| `19..20` | 2 bytes | `uint16 BE` | Metadata Byte Length $M$ (max 4096 bytes) |
| `21..N` | $M$ bytes | UTF-8 JSON | Metadata (`{ originalName, mimeType, size, createdAt }`) — **bound as AAD** |
| `N+1..` | Variable | `bytes` | Ciphertext + 128-bit AES-GCM Authentication Tag |

### Multi-File Archive Container (`.sbox` v2)
| Offset | Length | Type | Description |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 bytes | ASCII | Magic Bytes: `"SBOX"` (`0x53, 0x42, 0x4F, 0x58`) |
| `4` | 1 byte | `uint8` | Format Version (`0x02`) |
| `5` | 1 byte | `uint8` | Algorithm Identifier (`0x01` = AES-256-GCM) |
| `6` | 1 byte | `uint8` | Nonce Length (`0x0C` = 12 bytes) |
| `7..18` | 12 bytes | `bytes` | Cryptographically Secure 96-bit Nonce (IV) |
| `19..22` | 4 bytes | `uint32 BE` | Manifest Byte Length $M$ (max 1 MiB) |
| `23..N` | $M$ bytes | UTF-8 JSON | Manifest (`version`, `archiveName`, `fileCount`, `totalPlaintextSize`, `files`) — **bound as AAD** |
| `N+1..` | Variable | `bytes` | Concatenated File Payloads + 128-bit AES-GCM Authentication Tag |

---

## 4. Getting Started

### Prerequisites
- Node.js `v20.0.0` or higher
- npm `10.0.0` or higher

### Installation & Environment
```bash
git clone <repository-url>
cd SecureBox
npm install
cp .env.example .env
```

### Running Locally
Start the backend API server (port `3001`) and Vite dev server (port `3000`, proxying `/api` to `127.0.0.1:3001`) in separate terminals:

```bash
# Terminal 1: Backend API server
npm run server

# Terminal 2: Frontend Vite dev server
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser.

### Type Check & Automated Tests
```bash
npx tsc --noEmit
npm test
```
Runs all **13 test files (136 tests)** across AES-GCM cryptography, `.sbox` envelope packing/unpacking, archive restoration, SHA-256 hashing, cross-account sharing, session teardown, and server authorization.

### Production Build
```bash
npm run build
```
Compiles TypeScript and outputs the production frontend bundle to `dist/`.
