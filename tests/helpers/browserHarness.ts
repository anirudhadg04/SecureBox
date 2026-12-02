/**
 * Test helper: lets the real browser-side code (api.ts + AuthContext) talk to a live test server
 * from jsdom. The fetch shim resolves relative `/api/...` URLs against the server, keeps a cookie
 * jar like a browser, and bridges AbortSignals (jsdom's class is not the one Node's fetch accepts).
 */
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import type { Server } from 'http';
import { createApp } from '../../server';
import { AuthProvider, useAuth } from '../../src/ui/context/AuthContext';
import { api } from '../../src/services/api';

export type AuthCtx = ReturnType<typeof useAuth>;

export const realFetch: typeof fetch = globalThis.fetch;

export interface BrowserHarness {
  baseUrl: string;
  cookieJar: Map<string, string>;
  /** Current context value of the mounted AuthProvider. */
  ctx: () => AuthCtx;
  mount: () => Promise<void>;
  unmount: () => Promise<void>;
  waitFor: (cond: () => boolean, timeoutMs?: number) => Promise<void>;
  run: <T>(fn: (ctx: AuthCtx) => Promise<T>) => Promise<T>;
  close: () => void;
}

export function startBrowserHarness(): BrowserHarness {
  (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;
  const server: Server = createApp().listen(0);
  const baseUrl = `http://127.0.0.1:${(server.address() as any).port}`;
  const cookieJar = new Map<string, string>();
  let current: AuthCtx | null = null;
  let root: Root | null = null;
  let container: HTMLElement | null = null;

  const abortError = () => new DOMException('The operation was aborted.', 'AbortError');

  globalThis.fetch = (async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw, baseUrl);
    const signal = init.signal ?? undefined;
    if (signal?.aborted) throw abortError();
    const headers = new Headers(init.headers);
    if (cookieJar.size > 0) headers.set('Cookie', [...cookieJar].map(([k, v]) => `${k}=${v}`).join('; '));
    let body = init.body;
    // jsdom Blobs are not Node Blobs; hand Node's fetch the bytes instead.
    if (body && typeof (body as Blob).arrayBuffer === 'function' && !(body instanceof ArrayBuffer)) {
      body = new Uint8Array(await (body as Blob).arrayBuffer());
    }
    const res = await new Promise<Response>((resolve, reject) => {
      signal?.addEventListener('abort', () => reject(abortError()), { once: true });
      realFetch(url, { ...init, body, headers, signal: undefined }).then(resolve, reject);
    });
    for (const c of res.headers.getSetCookie()) {
      const [pair, ...attrs] = c.split(';');
      const [name, value] = pair.split('=');
      const cleared = !value || attrs.some((a) => /expires=Thu, 01 Jan 1970/i.test(a) || /max-age=0/i.test(a));
      if (cleared) cookieJar.delete(name.trim());
      else cookieJar.set(name.trim(), value.trim());
    }
    return res;
  }) as typeof fetch;

  const Probe: React.FC = () => {
    current = useAuth();
    return null;
  };

  const waitFor = async (cond: () => boolean, timeoutMs = 30_000) => {
    const start = Date.now();
    while (!cond()) {
      if (Date.now() - start > timeoutMs) throw new Error('waitFor timed out');
      await act(async () => {
        await new Promise((r) => setTimeout(r, 10));
      });
    }
  };

  return {
    baseUrl,
    cookieJar,
    ctx: () => {
      if (!current) throw new Error('AuthProvider not mounted');
      return current;
    },
    async mount() {
      api.setCsrfToken(null);
      container = document.createElement('div');
      document.body.appendChild(container);
      root = createRoot(container);
      await act(async () => {
        root!.render(React.createElement(AuthProvider, null, React.createElement(Probe)));
      });
      await waitFor(() => !!current && current.authState !== 'loading');
    },
    async unmount() {
      await act(async () => root?.unmount());
      container?.remove();
      root = null;
      current = null;
    },
    waitFor,
    async run(fn) {
      let out!: Awaited<ReturnType<typeof fn>>;
      await act(async () => {
        out = await fn(current!);
      });
      return out;
    },
    close() {
      globalThis.fetch = realFetch;
      server.close();
    },
  };
}
