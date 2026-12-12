import { describe, expect, it } from 'vitest';
import { describeDatabaseTarget, findConfigProblems } from '../../server/configCheck';

const complete = {
  NODE_ENV: 'production',
  APP_BASE_URL: 'https://securebox.example.com',
  SMTP_HOST: 'smtp.example.com',
  SMTP_USER: 'mailer',
  SMTP_PASS: 'secret',
};

const problemsWith = (env: Record<string, string | undefined>) => findConfigProblems(env as NodeJS.ProcessEnv);

describe('Production config check', () => {
  it('reports nothing outside production', () => {
    expect(problemsWith({ NODE_ENV: 'development' })).toEqual([]);
    expect(problemsWith({ NODE_ENV: 'test' })).toEqual([]);
  });

  it('reports nothing for a complete Docker or VPS setup', () => {
    expect(problemsWith(complete)).toEqual([]);
  });

  it('reports nothing for a complete Vercel setup', () => {
    expect(problemsWith({ ...complete, VERCEL: '1', CRON_SECRET: 'x'.repeat(64) })).toEqual([]);
  });

  it('flags a missing or localhost base URL', () => {
    expect(problemsWith({ ...complete, APP_BASE_URL: undefined })).toEqual([expect.stringContaining('APP_BASE_URL is not set')]);
    expect(problemsWith({ ...complete, APP_BASE_URL: 'http://localhost:3000' })).toEqual([expect.stringContaining('link to this machine')]);
    expect(problemsWith({ ...complete, APP_BASE_URL: 'http://127.0.0.1' })).toHaveLength(1);
  });

  it('accepts CLIENT_ORIGIN in place of APP_BASE_URL, as the mailer does', () => {
    expect(problemsWith({ ...complete, APP_BASE_URL: undefined, CLIENT_ORIGIN: 'https://securebox.example.com' })).toEqual([]);
  });

  it('does not mistake a domain starting with "localhost" for localhost', () => {
    expect(problemsWith({ ...complete, APP_BASE_URL: 'https://localhost-securebox.example.com' })).toEqual([]);
  });

  it('flags missing SMTP settings', () => {
    expect(problemsWith({ ...complete, SMTP_PASS: undefined })).toEqual([expect.stringContaining('SMTP')]);
  });

  it('flags a missing CRON_SECRET only on Vercel', () => {
    expect(problemsWith({ ...complete, VERCEL: '1' })).toEqual([expect.stringContaining('CRON_SECRET')]);
    expect(problemsWith(complete)).toEqual([]);
  });

  it('flags insecure cookies outside Vercel', () => {
    expect(problemsWith({ ...complete, COOKIE_SECURE: 'false' })).toEqual([expect.stringContaining('COOKIE_SECURE=false')]);
  });

  it('describes the database target without credentials', () => {
    expect(describeDatabaseTarget({})).toBe('local file');
    expect(describeDatabaseTarget({ DATABASE_URL: 'file:./data/securebox.db' })).toBe('local file');
    expect(describeDatabaseTarget({ DATABASE_URL: 'libsql://securebox-org.aws-ap-south-1.turso.io', DATABASE_AUTH_TOKEN: 'secret-token' })).toBe(
      'libsql://securebox-org.aws-ap-south-1.turso.io',
    );
    expect(describeDatabaseTarget({ TURSO_DATABASE_URL: 'libsql://user:pass@db.turso.io?authToken=secret' })).toBe('libsql://db.turso.io');
  });
});
