/**
 * Production configuration check. Settings that are missing do not stop the server (the app
 * still works), but each one quietly disables or breaks something, so it is reported once at
 * startup where it shows in the host's logs.
 *
 * DATABASE_URL on Vercel is not checked here: db.ts refuses to start without it.
 */
export function findConfigProblems(env: NodeJS.ProcessEnv = process.env): string[] {
  if (env.NODE_ENV !== 'production') return [];
  const problems: string[] = [];

  const baseUrl = env.APP_BASE_URL || env.CLIENT_ORIGIN;
  if (!baseUrl) {
    problems.push('APP_BASE_URL is not set: password-reset emails will link to http://localhost:3000. Set it to the public URL, e.g. https://securebox.example.com.');
  } else if (/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(baseUrl)) {
    problems.push(`APP_BASE_URL is ${baseUrl}: password-reset emails will link to this machine, not the public site.`);
  }

  if (!(env.SMTP_HOST && env.SMTP_USER && env.SMTP_PASS)) {
    problems.push('SMTP_HOST, SMTP_USER and SMTP_PASS are not all set: password-reset emails will not be sent.');
  }

  if (env.VERCEL && !env.CRON_SECRET) {
    problems.push('CRON_SECRET is not set: the daily /api/cron/retention job will be refused, so deleted files, expired shares and stale uploads are never purged.');
  }

  if (!env.VERCEL && env.COOKIE_SECURE === 'false') {
    problems.push('COOKIE_SECURE=false: session cookies will be sent over plain HTTP. Use this only for local testing.');
  }

  return problems;
}

let reported = false;

/** Logs configuration problems once per process. */
export function reportConfigProblems(): void {
  if (reported) return;
  reported = true;
  for (const problem of findConfigProblems()) {
    console.warn(`[SecureBox] Config warning: ${problem}`);
  }
}
