import { describe, expect, it, beforeAll, afterAll, beforeEach } from 'vitest';
import type { Server } from 'http';
import { createApp } from '../../server';
import { resetRateLimitStore } from '../../server/middleware';
import { MailMessage, setMailSenderForTesting, buildResetLink } from '../../server/mailer';
import { loginBody, registrationBody, resetBody, v2Registration } from '../helpers/v2Auth';

const PASSWORD = 'ResetMailPass!42';

describe('Password reset email', () => {
  let server: Server;
  let baseUrl: string;
  let outbox: MailMessage[] = [];

  beforeAll(() => {
    resetRateLimitStore();
    setMailSenderForTesting(async (m) => {
      outbox.push(m);
    });
    server = createApp().listen(0);
    baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
  });

  afterAll(() => {
    setMailSenderForTesting(null);
    server?.close();
  });

  beforeEach(() => {
    outbox = [];
    resetRateLimitStore();
  });

  const post = (path: string, body: unknown) =>
    fetch(`${baseUrl}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

  async function register(): Promise<string> {
    const username = `mail_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
    const email = `${username}@test.example`;
    const res = await post('/api/auth/register', registrationBody(username, email, await v2Registration(PASSWORD)));
    expect(res.status).toBe(201);
    return email;
  }

  const flush = () => new Promise((r) => setTimeout(r, 20));

  function tokenFrom(m: MailMessage): string {
    const match = m.text.match(/#reset-token=([A-Za-z0-9%_-]+)/);
    expect(match).not.toBeNull();
    return decodeURIComponent(match![1]);
  }

  it('emails a single-use link whose token resets the password', async () => {
    const email = await register();
    const res = await post('/api/auth/forgot-password', { email: email.toUpperCase() });
    const body = await res.json();
    expect(body.message).toMatch(/If an account matches/);
    expect('devResetToken' in body).toBe(false);
    await flush();

    expect(outbox).toHaveLength(1);
    expect(outbox[0].to).toBe(email);
    const token = tokenFrom(outbox[0]);
    expect(outbox[0].html).toContain(buildResetLink(token));

    expect((await post('/api/auth/reset-password', await resetBody(token, 'NewMailPass!77'))).status).toBe(200);
    expect((await post('/api/auth/reset-password', await resetBody(token, 'OtherPass!77'))).status).toBe(400);
    expect((await post('/api/auth/login', await loginBody(baseUrl, email, 'NewMailPass!77'))).status).toBe(200);
  });

  it('sends nothing for unknown emails but returns the same response', async () => {
    const res = await post('/api/auth/forgot-password', { email: 'nobody-here@test.example' });
    expect((await res.json()).message).toMatch(/If an account matches/);
    await flush();
    expect(outbox).toHaveLength(0);
  });

  it('invalidates earlier links when a new one is requested', async () => {
    const email = await register();
    await post('/api/auth/forgot-password', { email });
    await post('/api/auth/forgot-password', { email });
    await flush();
    expect(outbox).toHaveLength(2);
    const [first, second] = outbox.map(tokenFrom);
    expect((await post('/api/auth/reset-password', await resetBody(first, 'NewMailPass!77'))).status).toBe(400);
    expect((await post('/api/auth/reset-password', await resetBody(second, 'NewMailPass!77'))).status).toBe(200);
  });

  it('throttles reset emails per account', async () => {
    const email = await register();
    for (let i = 0; i < 5; i++) {
      const res = await post('/api/auth/forgot-password', { email });
      expect(res.status).toBe(200);
    }
    await flush();
    // Only this account's mail: a previous test's fire-and-forget email can still land in the outbox.
    expect(outbox.filter((m) => m.to === email)).toHaveLength(3);
  });

  it('reports that password reset is available when mail can be sent', async () => {
    const res = await fetch(`${baseUrl}/api/auth/capabilities`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ passwordResetEmail: true });
  });

  describe('without SMTP configured', () => {
    const saved: Record<string, string | undefined> = {};
    beforeEach(() => {
      setMailSenderForTesting(null);
      for (const k of ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS', 'SECUREBOX_DEV_RESET_PREVIEW']) {
        saved[k] = process.env[k];
        delete process.env[k];
      }
    });
    afterAll(() => {
      for (const [k, v] of Object.entries(saved)) if (v !== undefined) process.env[k] = v;
      setMailSenderForTesting(async (m) => {
        outbox.push(m);
      });
    });

    it('says reset is unavailable instead of pretending an email was sent', async () => {
      expect(await (await fetch(`${baseUrl}/api/auth/capabilities`)).json()).toEqual({ passwordResetEmail: false });
      const email = await register();
      const known = await post('/api/auth/forgot-password', { email });
      const unknown = await post('/api/auth/forgot-password', { email: 'nobody@test.example' });
      // Same answer for an existing and a missing account: it depends only on server configuration.
      expect(known.status).toBe(503);
      expect(unknown.status).toBe(503);
      expect(await known.json()).toEqual(await unknown.json());
      await flush();
      expect(outbox).toHaveLength(0);
    });
  });
});
