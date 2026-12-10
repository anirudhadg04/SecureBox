import express, { Request, Response } from 'express';
import cookieParser from 'cookie-parser';
import dotenv from 'dotenv';
import path from 'path';
import { fileURLToPath } from 'url';
import { closeDatabase, getDatabase } from './db';
import { sessionMiddleware } from './middleware';
import { authRouter } from './routes/auth';
import { documentsRouter } from './routes/documents';
import { sharingRouter } from './routes/sharing';
import { recoveryRouter } from './routes/recovery';
import { startRetentionSweeper } from './retention';

dotenv.config();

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

  // Initialize DB schema
  getDatabase();

  // Basic security headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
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

  // Health check
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', service: 'SecureBox Backend' });
  });

  // Serve static files in production
  if (process.env.NODE_ENV === 'production') {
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
    res.status(statusCode).json({
      error: err?.expose && err?.message ? err.message : 'Internal server error. Please try again later.',
    });
  });

  return app;
}

if (process.env.NODE_ENV !== 'test') {
  const port = Number(process.env.PORT) || 3001;
  const host = process.env.HOST || '0.0.0.0';
  const app = createApp();
  const server = app.listen(port, host, () => {
    console.log(`[SecureBox] Server running on ${host}:${port}`);
  });
  // Deleted documents and restore points are purged 7 days after deletion.
  const stopSweeper = startRetentionSweeper();

  const shutdown = (signal: string) => {
    console.log(`[SecureBox] Received ${signal}, shutting down cleanly...`);
    stopSweeper();
    server.close(() => {
      closeDatabase();
      process.exit(0);
    });
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}