// @vitest-environment jsdom
/**
 * Stage 4: automated WCAG 2.1 A/AA checks (axe-core) for the core panels, plus keyboard
 * behaviour of modal dialogs. Colour contrast cannot be computed in jsdom (no layout), so it is
 * covered separately by contrast.test.ts against the real CSS tokens.
 */
import { describe, expect, it, beforeAll, afterAll, afterEach, vi } from 'vitest';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import axe from 'axe-core';
import { AuthProvider } from '../../src/ui/context/AuthContext';
import { EncryptPanel } from '../../src/ui/components/EncryptPanel';
import { DecryptPanel } from '../../src/ui/components/DecryptPanel';
import { VaultPanel } from '../../src/ui/components/VaultPanel';
import { ShareModal } from '../../src/ui/components/ShareModal';
import { SendDecryptionKeyModal } from '../../src/ui/components/SendDecryptionKeyModal';
import { AuthModal } from '../../src/ui/components/AuthModal';
import { KeySecurityPanel } from '../../src/ui/components/KeySecurityPanel';
import type { VaultDocument } from '../../src/services/api';

(globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

const user = { id: 'usr-a11y', username: 'a11y_user', email: 'a11y@test.example', role: 'user', storageQuotaBytes: 104857600 };
const doc: VaultDocument = {
  id: 'doc-a11y',
  name: 'quarterly-report',
  ciphertext_size: 2048,
  plaintext_size: 2000,
  mime_type: 'application/pdf',
  format_version: 1,
  file_count: 1,
  sha256_ciphertext: 'ab'.repeat(32),
  wrapped_key_owner: '{}',
  created_at: Date.now(),
  updated_at: Date.now(),
  active_shares_count: 1,
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** Signed-in user, vault locked (cookie-restored session), with one document and one share each way. */
function stubFetch(path: string): Response {
  if (path === '/api/auth/me') return json({ user, csrfToken: 'csrf' });
  if (path === '/api/documents') return json({ documents: [doc], usageBytes: 2048, quotaBytes: 104857600 });
  if (path === '/api/sharing/shared-with-me')
    return json({
      shares: [
        {
          share_id: 'sh-in', document_id: 'doc-in', wrapped_key_recipient: 'x', ephemeralPublicKeyJwk: {}, recipient_key_version: 1,
          shared_at: Date.now(), sender_username: 'colleague', document_name: 'shared-plan', ciphertext_size: 100,
          plaintext_size: 90, mime_type: 'text/plain', format_version: 1, file_count: 1,
        },
      ],
    });
  if (path === '/api/sharing/shared-by-me')
    return json({
      shares: [
        {
          share_id: 'sh-out', document_id: doc.id, status: 'active', permission: 'read', shared_at: Date.now(),
          recipient_username: 'colleague', document_name: doc.name, ciphertext_size: 2048, plaintext_size: 2000,
          mime_type: 'application/pdf', format_version: 1, file_count: 1,
        },
      ],
    });
  return json({ error: 'Not found' }, 404);
}

const AXE_OPTIONS: axe.RunOptions = {
  runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'] },
  rules: { 'color-contrast': { enabled: false } }, // needs layout; see contrast.test.ts
};

async function axeViolations(root: HTMLElement): Promise<string[]> {
  // Expand disclosures so their contents are audited too.
  root.querySelectorAll('details').forEach((d) => (d.open = true));
  const result = await axe.run(root, AXE_OPTIONS);
  return result.violations.map(
    (v) => `${v.id} (${v.impact}): ${v.help}\n    ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join('\n    ')}`
  );
}

describe('Stage 4: accessibility of core panels (axe-core, WCAG 2.1 A/AA)', () => {
  let container: HTMLElement;
  let root: Root;
  const realFetch = globalThis.fetch;

  beforeAll(() => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      return stubFetch(new URL(url, 'http://localhost').pathname);
    }) as typeof fetch;
  });

  afterAll(() => {
    globalThis.fetch = realFetch;
  });

  afterEach(async () => {
    await act(async () => root?.unmount());
    container?.remove();
  });

  async function render(element: React.ReactElement, settleMs = 50): Promise<HTMLElement> {
    container = document.createElement('main'); // panels live inside the app's <main> landmark
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => {
      root.render(React.createElement(AuthProvider, null, element));
    });
    await act(async () => {
      await new Promise((r) => setTimeout(r, settleMs));
    });
    return container;
  }

  it.each([
    ['EncryptPanel', () => React.createElement(EncryptPanel)],
    ['DecryptPanel', () => React.createElement(DecryptPanel)],
    ['VaultPanel', () => React.createElement(VaultPanel)],
    ['KeySecurityPanel', () => React.createElement(KeySecurityPanel)],
    ['ShareModal', () => React.createElement(ShareModal, { document: doc, onClose: () => {}, onShareCreated: () => {} })],
    [
      'SendDecryptionKeyModal',
      () =>
        React.createElement(SendDecryptionKeyModal, {
          documentName: doc.name,
          keyHex: 'ab'.repeat(32),
          docId: doc.id,
          onClose: () => {},
        }),
    ],
    ['AuthModal', () => React.createElement(AuthModal, { onClose: () => {} })],
  ])('%s has no axe violations', async (name, make) => {
    const el = await render(make());
    expect(el.children.length).toBeGreaterThan(0);
    if (name === 'VaultPanel') {
      // Make sure the populated state (document row, shares, unlock form, key panel) is what was audited.
      expect(el.textContent).toContain('quarterly-report');
      expect(el.querySelector('input[type="password"]')).toBeTruthy();
      expect(el.querySelector('details.key-security-panel')).toBeTruthy();
    }
    expect(await axeViolations(el)).toEqual([]);
  });

  it('sanity check: the harness does report real violations', async () => {
    const el = await render(
      React.createElement('div', null, React.createElement('input', { type: 'text' }), React.createElement('button', null))
    );
    const ids = (await axeViolations(el)).map((v) => v.split(' ')[0]);
    expect(ids).toEqual(expect.arrayContaining(['label', 'button-name']));
  });
});

describe('Stage 4: modal keyboard behaviour', () => {
  let container: HTMLDivElement;
  let root: Root;

  afterEach(async () => {
    await act(async () => root?.unmount());
    container?.remove();
  });

  it('moves focus into the dialog, traps Tab, closes on Escape, and restores focus to the opener', async () => {
    const opener = document.createElement('button');
    opener.textContent = 'Share';
    document.body.appendChild(opener);
    opener.focus();

    const onClose = vi.fn();
    container = document.createElement('div');
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => {
      root.render(
        React.createElement(AuthProvider, null, React.createElement(ShareModal, { document: doc, onClose, onShareCreated: () => {} }))
      );
    });

    const dialog = container.querySelector('[role="dialog"]') as HTMLElement;
    expect(dialog).toBeTruthy();
    expect(dialog.contains(document.activeElement)).toBe(true);
    expect((document.activeElement as HTMLElement).tagName).toBe('INPUT');

    const focusables = Array.from(dialog.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled])'));
    const press = (key: string, shiftKey = false) =>
      document.activeElement!.dispatchEvent(new KeyboardEvent('keydown', { key, shiftKey, bubbles: true, cancelable: true }));

    // Tab from the last focusable wraps to the first; Shift+Tab from the first wraps to the last.
    focusables[focusables.length - 1].focus();
    press('Tab');
    expect(document.activeElement).toBe(focusables[0]);
    press('Tab', true);
    expect(document.activeElement).toBe(focusables[focusables.length - 1]);

    press('Escape');
    expect(onClose).toHaveBeenCalledTimes(1);

    await act(async () => root.unmount());
    expect(document.activeElement).toBe(opener);
    opener.remove();
  });
});
