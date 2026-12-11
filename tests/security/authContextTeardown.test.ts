// @vitest-environment jsdom
/**
 * Stage 3: real session-teardown integration tests.
 *
 * Unlike the simulated-state checks in logoutTeardown.test.ts, these mount the real
 * <AuthProvider> with the real `api` singleton (src/services/api.ts) and talk to a
 * live Express server from createApp(). The only test seam is a thin fetch shim that
 * (a) resolves the client's relative `/api/...` URLs against the test server,
 * (b) keeps a cookie jar the way a browser would, and (c) lets a test hold a request
 * open or fail it at the network layer. The AbortSignal that api.ts passes is honoured,
 * so cancellation is exercised through api.ts's own AbortController.
 */
import { describe, expect, it, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { registrationBody, v2Registration } from '../helpers/v2Auth';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import type { Server } from 'http';
import { createApp } from '../../server';
import { getDatabase } from '../../server/db';
import { resetRateLimitStore } from '../../server/middleware';
import { hashToken } from '../../server/crypto';
import { api } from '../../src/services/api';
import { AuthProvider, useAuth } from '../../src/ui/context/AuthContext';

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

type AuthCtx = ReturnType<typeof useAuth>;

const PASSWORD = 'Stage3Password!77';
const realFetch = globalThis.fetch;

let server: Server;
let baseUrl = '';
let cookieJar = new Map<string, string>();
/** Paths whose next request is held until the returned release() is called. */
const holds = new Map<string, Promise<void>>();
/** Paths whose requests fail with a network error. */
const networkFailures = new Set<string>();

function holdNext(path: string): () => void {
  let release!: () => void;
  holds.set(path, new Promise<void>((r) => (release = r)));
  return () => release();
}

async function shimFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  const url = new URL(raw, baseUrl);
  const path = url.pathname;
  const signal = init.signal ?? undefined;

  const abortError = () => new DOMException('The operation was aborted.', 'AbortError');
  if (signal?.aborted) throw abortError();

  const hold = holds.get(path);
  if (hold) {
    holds.delete(path);
    await new Promise<void>((resolve, reject) => {
      hold.then(resolve);
      signal?.addEventListener('abort', () => reject(abortError()), { once: true });
    });
  }
  if (networkFailures.has(path)) throw new TypeError('fetch failed');

  const headers = new Headers(init.headers);
  if (cookieJar.size > 0) {
    headers.set('Cookie', [...cookieJar].map(([k, v]) => `${k}=${v}`).join('; '));
  }
  // jsdom's AbortSignal is not the class Node's fetch accepts, so bridge the abort manually.
  const res = await new Promise<Response>((resolve, reject) => {
    signal?.addEventListener('abort', () => reject(abortError()), { once: true });
    realFetch(url, { ...init, headers, signal: undefined }).then(resolve, reject);
  });
  if (signal?.aborted) throw abortError();
  for (const c of res.headers.getSetCookie()) {
    const [pair, ...attrs] = c.split(';');
    const [name, value] = pair.split('=');
    const cleared = !value || attrs.some((a) => /expires=Thu, 01 Jan 1970/i.test(a) || /max-age=0/i.test(a));
    if (cleared) cookieJar.delete(name.trim());
    else cookieJar.set(name.trim(), value.trim());
  }
  return res;
}

async function registerUser(prefix: string): Promise<{ username: string; userId: string }> {
  const username = `${prefix}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
  const res = await realFetch(`${baseUrl}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(registrationBody(username, `${username}@test.example`, await v2Registration(PASSWORD))),
  });
  expect(res.status).toBe(201);
  return { username, userId: (await res.json()).user.id };
}

async function waitFor(cond: () => boolean, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (!cond()) {
    if (Date.now() - start > timeoutMs) throw new Error('waitFor timed out');
    await act(async () => {
      await new Promise((r) => setTimeout(r, 10));
    });
  }
}

describe('Stage 3: real AuthContext + api.ts session teardown', () => {
  let container: HTMLDivElement;
  let root: Root;
  let ctx: AuthCtx;

  const Probe: React.FC = () => {
    ctx = useAuth();
    return null;
  };

  async function mount(): Promise<void> {
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => {
      root.render(React.createElement(AuthProvider, null, React.createElement(Probe)));
    });
  }

  async function loginAs(username: string): Promise<void> {
    await act(async () => {
      await ctx.login(username, PASSWORD);
    });
    await waitFor(() => ctx.authState === 'authenticated' && ctx.sharingPrivateKey !== null);
  }

  beforeAll(() => {
    resetRateLimitStore();
    server = createApp().listen(0);
    baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
    globalThis.fetch = shimFetch as typeof fetch;
  });

  afterAll(() => {
    globalThis.fetch = realFetch;
    server?.close();
  });

  beforeEach(() => {
    cookieJar = new Map();
    holds.clear();
    networkFailures.clear();
    api.setCsrfToken(null);
  });

  afterEach(async () => {
    await act(async () => root?.unmount());
    container?.remove();
  });

  it('login populates real session state; logout wipes it client-side and revokes it server-side', async () => {
    const { username, userId } = await registerUser('s3life');
    await mount();
    await waitFor(() => ctx.authState === 'unauthenticated');
    const epochBefore = ctx.sessionEpoch;

    await loginAs(username);
    expect(ctx.user?.id).toBe(userId);
    expect(ctx.isVaultUnlocked).toBe(true);
    expect(ctx.masterKek).not.toBeNull();
    expect(api.getCsrfToken()).toBeTruthy();
    expect(cookieJar.has('sbox_session')).toBe(true);
    expect(ctx.sessionEpoch).toBeGreaterThan(epochBefore);

    const sessionCookie = cookieJar.get('sbox_session')!;
    const epochLoggedIn = ctx.sessionEpoch;

    let result!: Awaited<ReturnType<AuthCtx['logout']>>;
    await act(async () => {
      result = await ctx.logout();
    });

    expect(result).toEqual({ success: true, serverInvalidated: true, error: undefined });
    expect(ctx.user).toBeNull();
    expect(ctx.authState).toBe('unauthenticated');
    expect(ctx.masterKek).toBeNull();
    expect(ctx.sharingPrivateKey).toBeNull();
    expect(ctx.isVaultUnlocked).toBe(false);
    expect(ctx.sessionEpoch).toBeGreaterThan(epochLoggedIn);
    expect(api.getCsrfToken()).toBeNull();
    expect(cookieJar.has('sbox_session')).toBe(false);
    expect(ctx.logoutNotice).toBeNull();

    // The old session cookie is dead on the server, not just forgotten by the client.
    const replay = await realFetch(`${baseUrl}/api/documents`, { headers: { Cookie: `sbox_session=${sessionCookie}` } });
    expect(replay.status).toBe(401);
    const row = await getDatabase().prepare(`SELECT id FROM sessions WHERE session_token_hash = ?`).get(hashToken(sessionCookie));
    expect(row).toBeUndefined();
  });

  it('logout aborts in-flight api.ts requests through its AbortController so they cannot repopulate state', async () => {
    const { username } = await registerUser('s3abort');
    await mount();
    await waitFor(() => ctx.authState === 'unauthenticated');
    await loginAs(username);

    holdNext('/api/documents');
    const pending = api.listDocuments();
    const settled = pending.then(
      () => 'resolved',
      (e: Error) => e.message
    );

    await act(async () => {
      await ctx.logout();
    });

    expect(await settled).toBe('Request cancelled');
    expect(ctx.user).toBeNull();

    // A fresh request after teardown uses the new AbortController and is not pre-aborted.
    await expect(api.getMe()).resolves.toEqual({ user: null });
  });

  it('a server-side 401 on a protected call triggers automatic teardown with a notice', async () => {
    const { username, userId } = await registerUser('s3expire');
    await mount();
    await waitFor(() => ctx.authState === 'unauthenticated');
    await loginAs(username);
    const epochLoggedIn = ctx.sessionEpoch;

    // Server expires the session out from under the client.
    await getDatabase().prepare(`DELETE FROM sessions WHERE user_id = ?`).run(userId);

    await act(async () => {
      await expect(api.listDocuments()).rejects.toThrow();
    });

    expect(ctx.user).toBeNull();
    expect(ctx.authState).toBe('unauthenticated');
    expect(ctx.masterKek).toBeNull();
    expect(ctx.sharingPrivateKey).toBeNull();
    expect(api.getCsrfToken()).toBeNull();
    expect(ctx.sessionEpoch).toBeGreaterThan(epochLoggedIn);
    expect(ctx.logoutNotice).toMatch(/session has expired/i);
  });

  it('fails closed: if the server cannot be reached, logout still clears client state and reports it', async () => {
    const { username } = await registerUser('s3offline');
    await mount();
    await waitFor(() => ctx.authState === 'unauthenticated');
    await loginAs(username);

    networkFailures.add('/api/auth/logout');
    let result!: Awaited<ReturnType<AuthCtx['logout']>>;
    await act(async () => {
      result = await ctx.logout();
    });

    expect(result.success).toBe(true);
    expect(result.serverInvalidated).toBe(false);
    expect(result.error).toBeTruthy();
    expect(ctx.user).toBeNull();
    expect(ctx.masterKek).toBeNull();
    expect(ctx.sharingPrivateKey).toBeNull();
    expect(api.getCsrfToken()).toBeNull();
    expect(ctx.logoutNotice).toMatch(/signed out locally/i);
  });

  it('a stale initial /me check cannot overwrite a newer login', async () => {
    const { username, userId } = await registerUser('s3stale');
    const releaseMe = holdNext('/api/auth/me');
    await mount();
    expect(ctx.authState).toBe('loading');

    await loginAs(username);
    expect(ctx.user?.id).toBe(userId);

    // The /me request was issued with no cookie, so when released it reports "no user".
    await act(async () => {
      releaseMe();
      await new Promise((r) => setTimeout(r, 50));
    });

    expect(ctx.authState).toBe('authenticated');
    expect(ctx.user?.id).toBe(userId);
    expect(ctx.masterKek).not.toBeNull();
  });

  it('signing in as a different account tears down the previous account first', async () => {
    const first = await registerUser('s3first');
    const second = await registerUser('s3second');
    await mount();
    await waitFor(() => ctx.authState === 'unauthenticated');

    await loginAs(first.username);
    const firstKek = ctx.masterKek;
    const firstPriv = ctx.sharingPrivateKey;
    const epochFirst = ctx.sessionEpoch;

    await loginAs(second.username);
    expect(ctx.user?.id).toBe(second.userId);
    expect(ctx.masterKek).not.toBe(firstKek);
    expect(ctx.sharingPrivateKey).not.toBe(firstPriv);
    // teardown (+1) and new login (+1)
    expect(ctx.sessionEpoch).toBeGreaterThanOrEqual(epochFirst + 2);
  });
});
