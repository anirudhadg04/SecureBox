import express, { Request, Response } from 'express';
import crypto from 'crypto';
import cookieParser from 'cookie-parser';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import { getDatabase } from './db.js';
import { sessionMiddleware } from './middleware.js';
import { authRouter } from './routes/auth.js';
import { documentsRouter } from './routes/documents.js';
import { sharingRouter } from './routes/sharing.js';
import { recoveryRouter } from './routes/recovery.js';
import { librariesRouter } from './routes/libraries.js';
import { runMaintenance } from './retention.js';
import { reportConfigProblems } from './configCheck.js';

// quiet: no "injected env (0) from .env" line on every serverless cold start (Vercel has no .env file).
dotenv.config({ quiet: true });

// Content-Security-Policy. Keep in sync with main.py. 'wasm-unsafe-eval' lets hash-wasm compile the
// password KDF; data:/blob: cover the inline favicon and client-side download URLs.
export const CONTENT_SECURITY_POLICY =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

// ESM has no __dirname; derive it from this module's URL.
const serverDir = path.dirname(fileURLToPath(import.meta.url));

export function createApp(): express.Express {
  const app = express();

  // Respect reverse proxy headers (X-Forwarded-For / X-Forwarded-Proto) in production
  if (process.env.TRUST_PROXY !== undefined) {
    const hops = Number(process.env.TRUST_PROXY);
    app.set('trust proxy', Number.isNaN(hops) ? process.env.TRUST_PROXY === 'true' : hops);
  } else if (process.env.NODE_ENV === 'production') {
    app.set('trust proxy', 1);
  }

  // Open the database (schema migrates on first use).
  getDatabase();

  // Warn in the logs about production settings that are missing or unsafe.
  reportConfigProblems();

  // Basic security headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
    // HSTS for production (1 year including subdomains)
    if (process.env.NODE_ENV === 'production') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  // Body parser with 50MB limit for client-encrypted document payload blobs
  app.use(express.json({ limit: '50mb' }));
  app.use(express.urlencoded({ extended: true, limit: '50mb' }));
  app.use(cookieParser());

  // Session & Auth middleware
  app.use(sessionMiddleware);

  // Prevent caching of sensitive API responses and auth state
  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
  });

  // Mount API routers
  app.use('/api/auth', authRouter);
  app.use('/api/documents', documentsRouter);
  app.use('/api/sharing', sharingRouter);
  app.use('/api/recovery', recoveryRouter);
  app.use('/api/libraries', librariesRouter);

  // Health check
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', service: 'SecureBox Backend' });
  });

  // Periodic maintenance (purges, share expiry, stale uploads). Vercel Cron calls this daily with
  // "Authorization: Bearer $CRON_SECRET"; servers that run continuously use the in-process sweeper.
  app.get('/api/cron/retention', async (req: Request, res: Response) => {
    const secret = process.env.CRON_SECRET;
    const given = req.headers.authorization ?? '';
    const expected = `Bearer ${secret}`;
    if (!secret || given.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected))) {
      res.status(401).json({ error: 'Unauthorized' });
      return;
    }
    res.json({ ok: true, ...(await runMaintenance()) });
  });

  // Unknown API routes answer in JSON, not with an HTML error page.
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'Not found.' });
  });

  // Serve static files in production
  // On Vercel the CDN serves dist/ and only /api reaches this app.
  if (process.env.NODE_ENV === 'production' && !process.env.VERCEL) {
    const distPath = path.resolve(serverDir, '../dist');
    app.use(express.static(distPath));
    // SPA fallback for non-API routes. Express 5 (path-to-regexp v8) rejects a bare '*' path.
    app.get(/^(?!\/api(?:\/|$)).*/, (_req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  // Safe global error handler (ensures structured JSON without leaking stack traces or internal DB errors)
  app.use((err: any, _req: Request, res: Response, _next: express.NextFunction) => {
    const statusCode = typeof err?.status === 'number' && err.status >= 400 && err.status < 600 ? err.status : 500;
    // Logged server-side only (message, never request data); the client gets a generic reply.
    if (statusCode >= 500) console.error('[SecureBox] Request failed:', err?.message ?? err);
    res.status(statusCode).json({
      error: err?.expose && err?.message ? err.message : 'Internal server error. Please try again later.',
    });
  });

  return app;
}

