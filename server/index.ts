import { createApp } from './app.js';
import { closeDatabase } from './db.js';
import { startRetentionSweeper } from './retention.js';

export { createApp, CONTENT_SECURITY_POLICY } from './app.js';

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