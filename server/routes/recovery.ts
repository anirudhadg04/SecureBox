import { Router, Response } from 'express';
import { getDatabase } from '../db';
import { isValidKekEnvelopePayload } from '../crypto';
import { AuthenticatedRequest, createRateLimiter, requireAuth, requireCsrf } from '../middleware';
import { audit } from '../audit';

export const recoveryRouter = Router();

const rekeyLimiter = createRateLimiter(60 * 1000, 5, 'Too many recovery attempts. Please wait a minute.');

interface KitBody {
  wrappedKek: unknown;
  kind: unknown;
  threshold?: unknown;
  shareCount?: unknown;
}

type ValidKit = { wrappedKek: string; kind: 'code' | 'shamir'; threshold: number | null; shareCount: number | null };

function parseKit(body: KitBody | null | undefined): ValidKit | null {
  if (!body || !isValidKekEnvelopePayload(body.wrappedKek)) return null;
  if (body.kind === 'code') {
    return { wrappedKek: body.wrappedKek, kind: 'code', threshold: null, shareCount: null };
  }
  if (body.kind === 'shamir') {
    const t = body.threshold;
    const n = body.shareCount;
    if (!Number.isInteger(t) || !Number.isInteger(n) || (t as number) < 2 || (n as number) < (t as number) || (n as number) > 255) {
      return null;
    }
    return { wrappedKek: body.wrappedKek, kind: 'shamir', threshold: t as number, shareCount: n as number };
  }
  return null;
}

function upsertKit(userId: string, kit: ValidKit, now: number): void {
  getDatabase().prepare(`
    INSERT INTO recovery_kits (user_id, wrapped_kek, kind, threshold, share_count, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(user_id) DO UPDATE SET
      wrapped_kek = excluded.wrapped_kek, kind = excluded.kind, threshold = excluded.threshold,
      share_count = excluded.share_count, created_at = excluded.created_at
  `).run(userId, kit.wrappedKek, kit.kind, kit.threshold, kit.shareCount, now);
}

/**
 * GET /api/recovery/kit
 * Returns the caller's sealed KEK (useless without the offline recovery secret) and kit shape.
 */
recoveryRouter.get('/kit', requireAuth, (req: AuthenticatedRequest, res: Response): void => {
  const row = getDatabase().prepare(`
    SELECT wrapped_kek, kind, threshold, share_count, created_at FROM recovery_kits WHERE user_id = ?
  `).get(req.user!.id) as
    | { wrapped_kek: string; kind: 'code' | 'shamir'; threshold: number | null; share_count: number | null; created_at: number }
    | undefined;
  if (!row) {
    res.status(404).json({ error: 'No recovery kit has been created for this account.' });
    return;
  }
  res.json({
    wrappedKek: row.wrapped_kek,
    kind: row.kind,
    threshold: row.threshold,
    shareCount: row.share_count,
    createdAt: row.created_at,
  });
});

/**
 * PUT /api/recovery/kit
 * Creates or replaces the caller's recovery kit. Replacing invalidates the previous code/shares.
 */
recoveryRouter.put('/kit', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const kit = parseKit(req.body);
  if (!kit) {
    audit(req, { userId, action: 'recovery.kit_create', resourceType: 'recovery_kit', resourceId: userId, status: 'failure', details: { reason: 'invalid_kit' } });
    res.status(400).json({ error: 'Invalid recovery kit.' });
    return;
  }
  upsertKit(userId, kit, Date.now());
  audit(req, { userId, action: 'recovery.kit_create', resourceType: 'recovery_kit', resourceId: userId, status: 'success', details: { kind: kit.kind, threshold: kit.threshold, shareCount: kit.shareCount } });
  res.json({ message: 'Recovery kit saved.', kind: kit.kind });
});

/**
 * DELETE /api/recovery/kit
 */
recoveryRouter.delete('/kit', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const result = getDatabase().prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId);
  audit(req, { userId, action: 'recovery.kit_delete', resourceType: 'recovery_kit', resourceId: userId, status: result.changes ? 'success' : 'failure' });
  res.json({ message: result.changes ? 'Recovery kit deleted.' : 'No recovery kit existed.' });
});

class RekeyAbort extends Error {
  constructor(public readonly reason: string, message: string) {
    super(message);
  }
}

/**
 * POST /api/recovery/rekey
 * After the client recovers its old KEK (via the recovery secret) it re-wraps every stored key
 * under the KEK from the new password and submits them here in one atomic swap:
 *   { encryptedPrivateKey: string | null,
 *     history: [{ keyVersion, encryptedPrivateKey }],
 *     documents: [{ id, wrappedKeyOwner }],
 *     recoveryKit: { wrappedKek, kind, threshold?, shareCount? } | null }
 * The submission must cover exactly the caller's documents and retired keys, so a partial
 * re-key can never leave some items under the old KEK. The old kit is always discarded
 * because it seals the old KEK.
 */
recoveryRouter.post('/rekey', rekeyLimiter, requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const { encryptedPrivateKey = null, history = [], documents = [], recoveryKit = null } = req.body ?? {};

  const shapeOk =
    (encryptedPrivateKey === null || isValidKekEnvelopePayload(encryptedPrivateKey)) &&
    Array.isArray(history) &&
    history.every((h: any) => h && Number.isSafeInteger(h.keyVersion) && isValidKekEnvelopePayload(h.encryptedPrivateKey)) &&
    Array.isArray(documents) &&
    documents.length <= 100_000 &&
    documents.every((d: any) => d && typeof d.id === 'string' && isValidKekEnvelopePayload(d.wrappedKeyOwner));
  const kit = recoveryKit === null ? null : parseKit(recoveryKit);

  if (!shapeOk || (recoveryKit !== null && !kit)) {
    audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: 'invalid_request' } });
    res.status(400).json({ error: 'Invalid re-key request.' });
    return;
  }

  const db = getDatabase();
  const now = Date.now();
  try {
    db.transaction(() => {
      const keypair = db.prepare(`SELECT 1 FROM user_keypairs WHERE user_id = ?`).get(userId);
      if (!!keypair !== (encryptedPrivateKey !== null)) {
        throw new RekeyAbort('keypair_mismatch', 'Re-key must include exactly the current sharing private key.');
      }

      const ownedDocs = db.prepare(`SELECT id FROM documents WHERE owner_id = ?`).all(userId) as Array<{ id: string }>;
      const submittedDocs = new Set((documents as Array<{ id: string }>).map((d) => d.id));
      if (submittedDocs.size !== documents.length || submittedDocs.size !== ownedDocs.length || !ownedDocs.every((d) => submittedDocs.has(d.id))) {
        throw new RekeyAbort('document_set_mismatch', 'Re-key must cover every document in your vault. Reload and try again.');
      }

      const retired = db.prepare(`SELECT key_version FROM user_keypair_history WHERE user_id = ?`).all(userId) as Array<{ key_version: number }>;
      const submittedHistory = new Set((history as Array<{ keyVersion: number }>).map((h) => h.keyVersion));
      if (submittedHistory.size !== history.length || submittedHistory.size !== retired.length || !retired.every((r) => submittedHistory.has(r.key_version))) {
        throw new RekeyAbort('history_set_mismatch', 'Re-key must cover every retired sharing key. Reload and try again.');
      }

      if (encryptedPrivateKey !== null) {
        db.prepare(`UPDATE user_keypairs SET encrypted_private_key = ? WHERE user_id = ?`).run(encryptedPrivateKey, userId);
      }
      const updHistory = db.prepare(`UPDATE user_keypair_history SET encrypted_private_key = ? WHERE user_id = ? AND key_version = ?`);
      for (const h of history as Array<{ keyVersion: number; encryptedPrivateKey: string }>) {
        updHistory.run(h.encryptedPrivateKey, userId, h.keyVersion);
      }
      const updDoc = db.prepare(`UPDATE documents SET wrapped_key_owner = ?, updated_at = ? WHERE id = ? AND owner_id = ?`);
      for (const d of documents as Array<{ id: string; wrappedKeyOwner: string }>) {
        updDoc.run(d.wrappedKeyOwner, now, d.id, userId);
      }

      db.prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId);
      if (kit) upsertKit(userId, kit, now);
    })();
  } catch (err) {
    if (err instanceof RekeyAbort) {
      audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: err.reason } });
      res.status(409).json({ error: err.message });
      return;
    }
    audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: 'server_error' } });
    res.status(500).json({ error: 'Re-key failed. No changes were made.' });
    return;
  }

  audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'success', details: { documents: documents.length, retiredVersions: history.length, newKit: !!kit } });
  res.json({ message: 'Vault keys re-wrapped under your new password.', documents: documents.length, newKit: !!kit });
});
