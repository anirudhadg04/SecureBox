# SecureBox

> **Privacy-first document protection vault with client-side authenticated AES-256-GCM encryption, multi-file `.sbox` archives, SHA-256 integrity verification, and recipient-bound ECDH P-256 sharing.**

SecureBox is a full-stack web application designed to give users cryptographic control over sensitive documents and multi-file collections. Encryption, decryption, archive packaging, and asymmetric key wrapping run in the browser via the native W3C Web Crypto API (`crypto.subtle`), paired with an Express 5 + SQLite backend for encrypted vault persistence and cross-account sharing.

> **Security Note:** All four hardening stages in [mdfiles/IMPLEMENTATION_PLAN.md](./mdfiles/IMPLEMENTATION_PLAN.md) are implemented: client-side KEK custody, audit logging and backend hardening, frontend correctness, and key lifecycle (rotation, offline recovery kits, chunked large-file encryption, WCAG 2.1 AA). See [SECURITY.md](./SECURITY.md) for the threat model and the exact guarantees and limits.

---

## 1. Documentation Index

- **[Features List](./mdfiles/FEATURES.md)** — Implemented capabilities and completed roadmap
- **[System Architecture](./mdfiles/ARCHITECTURE.md)** — Component boundaries, `.sbox` binary specs, DB schema, and API surface
- **[Implementation Plan](./mdfiles/IMPLEMENTATION_PLAN.md)** — 4-stage roadmap (complete) with acceptance criteria
- **[Security Specification](./SECURITY.md)** — Threat model, OWASP Top 10 mapping, and cryptographic details

---

## 2. Architecture Overview

```
[ React 18 + Vite UI ]  (Web Crypto API: AES-256-GCM, ECDH P-256, HKDF, SHA-256)
          │
          │  /api/* (Vite Proxy -> :3001, uvicorn gateway main.py, or a Vercel Function)
          │  HttpOnly SameSite=Strict Cookie + X-SecureBox-CSRF Header
          ▼
[ Express 5 API Server ] (Auth, Rate Limiting, CSRF, Quota & Access Control)
          │
          ▼
[ SQLite / libSQL ] (Users, Sessions, Keypairs, Documents + encrypted 2 MiB chunks, Shares, Audit)
   local file (WAL)  or  Turso (hosted libSQL) on Vercel
```

- **Pure-local by default**: encrypting and decrypting happen entirely in the browser and never touch the server. The server only stores what you choose to keep (your vault) or send.
- **Storage**: each account has a quota (default **25 MB**, `USER_STORAGE_QUOTA_BYTES`) covering vault files and files being sent. A file uploaded only to be sent is kept out of the vault and deleted once its shares expire (**7 days**, `SHARE_TTL_DAYS`); the sender can choose *Save to Private Vault* to keep it.

### Key Modules
- **`src/core/crypto/`**: AES-256-GCM encryption/decryption (`aesGcm.ts`), 256-bit key utilities (`keyUtils.ts`), ECDH P-256 + HKDF-SHA256 key wrapping (`sharingKeyUtils.ts`), and high-level `.sbox` routing (`service.ts`).
- **`src/core/envelope/`**: Binary `.sbox` v1 (single-file), v2 (archive) and v3 (chunked large file, `chunkedEnvelope.ts`) packing, unpacking, and strict bounds validation.
- **`src/core/crypto/passwordKdf.ts`**: Argon2id + HKDF password derivation (`authKey` for the server, a wrapping key that never leaves the browser) and sealing of the random vault key.
- **`src/core/recovery/`**: Shamir's Secret Sharing over GF(256) (`shamir.ts`) and the offline recovery kit: codes, shares, and KEK escrow (`recoveryKit.ts`).
- **`src/core/archive/`**: Multi-file packaging, path traversal sanitization, NTFS case-folding deduplication, per-file SHA-256 verification, and ZIP restoration.
- **`src/core/hashing/`**: Canonical SHA-256 digest generation and comparison.
- **`src/ui/`**: Glassmorphic React UI with `AuthContext` (`sessionEpoch`-based fail-closed teardown, `AbortController` cancellation, `401` auto-logout, sharing-key rotation, and vault recovery), plus `KeySecurityPanel` for managing keys and recovery kits.
- **`server/`**: Express 5 backend (`app.ts`, started by `index.ts` or by Vercel through `api/index.ts`), libSQL database layer for a local SQLite file or Turso (`db.ts`), encrypted chunk storage (`blobstore.ts`), retention and share expiry (`retention.ts`), v2 credential checks (`credentials.ts`: browser-derived Argon2id `authKey`, stored as a PBKDF2-SHA512 hash in `crypto.ts`), CSRF/rate-limit middleware (`middleware.ts`), audit logging (`audit.ts`), and modular routes (`auth.ts`, `documents.ts`, `sharing.ts`, `recovery.ts`).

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

### Chunked Large-File Container (`.sbox` v3)
Used automatically for single files of 32 MiB or more. Each chunk is a separate AES-256-GCM message, so files are encrypted, decrypted and uploaded one chunk at a time.

| Offset | Length | Type | Description |
| :--- | :--- | :--- | :--- |
| `0..3` | 4 bytes | ASCII | Magic Bytes: `"SBOX"` |
| `4` | 1 byte | `uint8` | Format Version (`0x03`) |
| `5` | 1 byte | `uint8` | Algorithm Identifier (`0x01` = AES-256-GCM) |
| `6` | 1 byte | `uint8` | Nonce Prefix Length (`0x08`) |
| `7..14` | 8 bytes | `bytes` | Random Nonce Prefix |
| `15..18` | 4 bytes | `uint32 BE` | Chunk Size in plaintext bytes (default 4 MiB) |
| `19..20` | 2 bytes | `uint16 BE` | Metadata Byte Length $M$ (max 4096 bytes) |
| `21..N` | $M$ bytes | UTF-8 JSON | Metadata (`{ originalName, mimeType, size, createdAt }`) |
| `N+1..` | Variable | `bytes` | Chunks back to back: each is ciphertext + 128-bit tag |

Chunk *i* uses nonce `prefix || uint32 BE(i)` and AAD `header || uint32 BE(i) || final-flag`, which authenticates the header, the chunk order and the end of the file.

---

## 4. Key Lifecycle & Recovery

- **Sharing key rotation**: *My Vault → Key security & recovery → Rotate sharing keys* issues a new ECDH P-256 keypair (`key_version + 1`). Shares you have received are re-wrapped to the new key in your browser, and older key versions are kept (encrypted) so nothing becomes unreadable. New shares to you are issued under the new version.
- **Recovery kit**: create a single recovery code or split it into *M-of-N* shares (Shamir's Secret Sharing). If you later reset a forgotten password, sign in with the new password, open *Key security & recovery*, and enter the code or any *M* shares. Your vault keys are re-protected under the new password, and a replacement kit is issued.
- **Large files**: files of any size up to your storage quota are encrypted in chunks and uploaded in 2 MiB pieces (`POST /api/documents/uploads`, then `PUT …/chunks/:seq`, then `POST …/complete`), and downloaded the same way (`GET /api/documents/:id/manifest`, `GET …/chunks/:seq`). Every request stays below serverless body limits (4.5 MB on Vercel). `POST /api/documents/upload` (one streaming request) remains for self-hosted servers.

---

## 5. Getting Started

### Prerequisites
- Node.js `v20.0.0` or higher
- npm `10.0.0` or higher
- Python `3.10` or higher (only for the uvicorn entry point)

### Installation & Environment
```bash
git clone <repository-url>
cd SecureBox
npm install
pip install -r requirements.txt
cp .env.example .env
```

### Running with uvicorn (single command)
```bash
python -m uvicorn main:app --reload --host 127.0.0.1 --port 8081
```
Open [http://127.0.0.1:8081](http://127.0.0.1:8081). `main.py` is a small ASGI gateway: it serves the built frontend from `dist/` (building it first if missing), starts the Node/Express backend as a child process on a private loopback port, and proxies `/api/*` to it. The backend restarts on `server/*.ts` changes, and `--reload` restarts everything when `main.py` changes. After editing `src/`, run `npm run build` to refresh `dist/` (or set `SECUREBOX_BUILD=always`). Set `APP_BASE_URL=http://127.0.0.1:8081` so password-reset links point here.

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECUREBOX_BUILD` | `auto` | `auto` builds `dist/` only if missing; `always` / `never` |
| `SECUREBOX_NODE_WATCH` | on unless `NODE_ENV=production` | restart the backend when `server/` changes |
| `SECUREBOX_BACKEND_PORT` | random free port | fixed loopback port for the backend |
| `SECUREBOX_BACKEND_URL` | — | proxy to an already-running backend instead of starting one |

### Running Locally (hot-reloading frontend)
Start the backend API server (port `3001`) and Vite dev server (port `3000`, proxying `/api` to `127.0.0.1:3001`) in separate terminals:

```bash
# Terminal 1: Backend API server
npm run server

# Terminal 2: Frontend Vite dev server
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) in your browser.

### Password Reset Email (SMTP)
"Forgot password" emails a single-use reset link (valid 15 minutes, max 3 requests per account per 15 minutes). The token travels in the URL fragment (`/#reset-token=...`), so it never reaches server or proxy logs. Configure SMTP in `.env` (git-ignored):

```bash
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_SECURE=true
SMTP_USER=you@gmail.com
SMTP_PASS=your16charapppassword   # Google App Password, not your Gmail password
APP_BASE_URL=http://localhost:3000  # public URL used in the link
```

For Gmail, enable 2-Step Verification and create an App Password at https://myaccount.google.com/apppasswords. If SMTP is not configured, no email is sent and the server logs a warning.

### Type Check & Automated Tests
```bash
npx tsc --noEmit
npm test
```
Runs all **26 test files (239 tests)** across AES-GCM cryptography, `.sbox` v1/v2/v3 envelopes (including tampering cases), archive restoration, SHA-256 hashing, base64 encoding, Shamir secret sharing and recovery kits, cross-account sharing, key rotation and vault recovery through the real `AuthContext`, streaming binary uploads, session teardown, audit logging, server authorization, and WCAG 2.1 AA accessibility (axe-core and colour contrast).

### Production Build
```bash
npm run build
NODE_ENV=production npm start
```
Compiles TypeScript, outputs the production frontend bundle to `dist/`, and serves the full application on port `3001` (Node only, no Python). The Docker image instead uses the uvicorn gateway.

### Docker Deployment
A multi-stage `Dockerfile` and `docker-compose.yml` are included for single-container deployments. The container runs `python -m uvicorn main:app` as a non-root `node` user on `$PORT` (default `8081`), keeps the Node backend on a private loopback port, stores SQLite and `.sbox` files in `/app/data`, and includes an `/api/health` healthcheck:

```bash
# Build and start with Docker Compose
docker compose up -d --build
```

Or build and run directly with Docker:
```bash
docker build -t securebox:latest .
docker run -d \
  --name securebox \
  -p 8081:8081 \
  -v securebox_data:/app/data \
  securebox:latest
```
Then open [http://localhost:8081](http://localhost:8081).

### Deploying for free: Vercel + Turso
The whole app runs on free tiers: Vercel Hobby serves the frontend and runs the API as one serverless function, and Turso (hosted libSQL) stores the database, including the encrypted file chunks. Vercel Hobby is for non-commercial use.

1. **Create the database** (free: 5 GB storage, 500M row reads, 10M row writes per month):
   ```bash
   turso auth signup                 # or: turso auth login
   turso db create securebox          # pick the region closest to your Vercel functions (default: Washington, D.C. / iad1)
   turso db show securebox --url      # -> DATABASE_URL (libsql://…)
   turso db tokens create securebox   # -> DATABASE_AUTH_TOKEN
   ```
   The schema is created automatically on first request.
2. **Import the repository in Vercel** (*Add New → Project*). `vercel.json` sets the build (`npm run build` → `dist/`), routes `/api/*` to `api/index.ts`, adds the security headers, and schedules the daily maintenance cron.
3. **Set environment variables** (*Project → Settings → Environment Variables*):
   - `DATABASE_URL`, `DATABASE_AUTH_TOKEN` from step 1
   - `CRON_SECRET`: a long random string (`node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`). Vercel sends it to `/api/cron/retention` once a day to expire shares, purge deleted files and clean up unfinished uploads.
   - `APP_BASE_URL=https://<your-project>.vercel.app` and, optionally, `SMTP_*` for password-reset emails
   - Optional: `USER_STORAGE_QUOTA_BYTES` (default 25 MB), `SHARE_TTL_DAYS` (default 7)
4. **Deploy.** Open the site and create an account; `GET /api/health` should return `{"status":"ok"}`.

Notes:
- Rate limits are counted in the database on Vercel (`RATE_LIMIT_STORE=db`), so they hold across function instances.
- With the default 25 MB quota, the 5 GB Turso free tier fits about 200 accounts at full quota; most use far less. Raise or lower the quota to taste.
- Expired shares stop working immediately; the daily cron only reclaims their storage.

### Deploying (any Docker host: VPS, Render, Railway, Fly.io, etc.)
1. **Build from the `Dockerfile`.** No build command or start command is needed; the image's `CMD` starts uvicorn.
2. **Port:** the app listens on `$PORT`. Most platforms inject it automatically; otherwise it defaults to `8081`.
3. **Persistent storage (required):** mount a persistent volume/disk at `/app/data`. Without one, every redeploy wipes all accounts and documents.
4. **HTTPS:** terminate TLS at the platform or a reverse proxy. Session cookies are `Secure` and Web Crypto needs a secure context.
5. **Environment variables:**
   - `APP_BASE_URL=https://your-domain` (password-reset links)
   - `SMTP_*` for reset emails (see above)
   - `FORWARDED_ALLOW_IPS`: IP/CIDR of the proxy in front of the container, so uvicorn trusts its `X-Forwarded-For` and rate limits see real client IPs. Default `127.0.0.1` (trust nobody external). On PaaS hosts, use the platform's documented proxy range. Avoid `*` unless the container is unreachable except through the proxy.
6. **Single instance only** with the default local SQLite file. To run several replicas, set `DATABASE_URL`/`DATABASE_AUTH_TOKEN` to a Turso database and `RATE_LIMIT_STORE=db`.
7. **Health check path:** `/api/health`.

> **HTTPS Required in Production:** `NODE_ENV=production` enables `Secure` session cookies, and browser `window.crypto.subtle` requires a secure context (`https://` or `localhost`). Place SecureBox behind an HTTPS reverse proxy (Nginx, Caddy, Cloudflare, etc.). Set `COOKIE_SECURE=false` only if testing temporarily over plain HTTP on a non-localhost LAN IP.
