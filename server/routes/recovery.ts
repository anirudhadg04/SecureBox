import { Router, Response } from 'express';
import { getDatabase } from '../db';
import fs from 'fs';
import { isValidKekEnvelopePayload, verifyPassword } from '../crypto';
import { resolveStoragePath } from './documents';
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

/** New kits start unconfirmed: they protect nothing until the user confirms storing the code. */
function upsertKit(userId: string, kit: ValidKit, now: number): void {
  getDatabase().prepare(`
    INSERT INTO recovery_kits (user_id, wrapped_kek, kind, threshold, share_count, created_at, confirmed_at)
    VALUES (?, ?, ?, ?, ?, ?, NULL)
    ON CONFLICT(user_id) DO UPDATE SET
      wrapped_kek = excluded.wrapped_kek, kind = excluded.kind, threshold = excluded.threshold,
      share_count = excluded.share_count, created_at = excluded.created_at, confirmed_at = NULL
  `).run(userId, kit.wrappedKek, kit.kind, kit.threshold, kit.shareCount, now);
}

/**
 * An unconfirmed kit younger than this blocks automatic issuing, so two tabs can never each show a
 * different code. Older unconfirmed kits are treated as abandoned (the code was never saved).
 */
export const PENDING_KIT_TTL_MS = 10 * 60 * 1000;

/** Verifies the caller's account password; used before irreversible key operations. */
async function checkPassword(userId: string, password: unknown): Promise<boolean> {
  if (typeof password !== 'string' || !password) return false;
  const row = getDatabase().prepare(`SELECT password_hash, password_salt FROM users WHERE id = ?`).get(userId) as
    | { password_hash: string; password_salt: string }
    | undefined;
  return !!row && (await verifyPassword(password, row.password_salt, row.password_hash));
}

/**
 * GET /api/recovery/kit
 * Returns the caller's sealed KEK (useless without the offline recovery secret) and kit shape.
 */
recoveryRouter.get('/kit', requireAuth, (req: AuthenticatedRequest, res: Response): void => {
  const row = getDatabase().prepare(`
    SELECT wrapped_kek, kind, threshold, share_count, created_at, confirmed_at FROM recovery_kits WHERE user_id = ?
  `).get(req.user!.id) as
    | { wrapped_kek: string; kind: 'code' | 'shamir'; threshold: number | null; share_count: number | null; created_at: number; confirmed_at: number | null }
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
    confirmed: row.confirmed_at !== null,
  });
});

/**
 * PUT /api/recovery/kit   { wrappedKek, kind, threshold?, shareCount?, ifAbsent? }
 * Creates or replaces the caller's recovery kit. Replacing invalidates the previous code/shares.
 * With ifAbsent, the write is refused (409) if a confirmed kit, or a recent unconfirmed one,
 * already exists; the check and the write are one transaction.
 */
recoveryRouter.put('/kit', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const kit = parseKit(req.body);
  if (!kit) {
    audit(req, { userId, action: 'recovery.kit_create', resourceType: 'recovery_kit', resourceId: userId, status: 'failure', details: { reason: 'invalid_kit' } });
    res.status(400).json({ error: 'Invalid recovery kit.' });
    return;
  }
  const now = Date.now();
  const db = getDatabase();
  const written = db.transaction(() => {
    if (req.body?.ifAbsent === true) {
      const existing = db.prepare(`SELECT created_at, confirmed_at FROM recovery_kits WHERE user_id = ?`).get(userId) as
        | { created_at: number; confirmed_at: number | null }
        | undefined;
      if (existing && (existing.confirmed_at !== null || now - existing.created_at < PENDING_KIT_TTL_MS)) return false;
    }
    upsertKit(userId, kit, now);
    return true;
  })();
  if (!written) {
    res.status(409).json({ error: 'A recovery kit already exists.' });
    return;
  }
  audit(req, { userId, action: 'recovery.kit_create', resourceType: 'recovery_kit', resourceId: userId, status: 'success', details: { kind: kit.kind, threshold: kit.threshold, shareCount: kit.shareCount } });
  res.json({ message: 'Recovery kit saved.', kind: kit.kind });
});

/**
 * POST /api/recovery/kit/confirm   { wrappedKek }
 * Marks the kit as stored by the user. Identified by its sealed KEK so a stale tab can never
 * confirm a newer kit whose code it never showed.
 */
recoveryRouter.post('/kit/confirm', requireAuth, requireCsrf, (req: AuthenticatedRequest, res: Response): void => {
  const userId = req.user!.id;
  const wrappedKek = req.body?.wrappedKek;
  if (typeof wrappedKek !== 'string' || !wrappedKek) {
    res.status(400).json({ error: 'wrappedKek required.' });
    return;
  }
  const result = getDatabase()
    .prepare(`UPDATE recovery_kits SET confirmed_at = ? WHERE user_id = ? AND wrapped_kek = ?`)
    .run(Date.now(), userId, wrappedKek);
  audit(req, { userId, action: 'recovery.kit_confirm', resourceType: 'recovery_kit', resourceId: userId, status: result.changes ? 'success' : 'failure' });
  if (!result.changes) {
    res.status(409).json({ error: 'This recovery code has been replaced by a newer one.' });
    return;
  }
  res.json({ message: 'Recovery kit confirmed.' });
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
 *   { password: string,            // current account password, verified here
 *     encryptedPrivateKey: string | null,
 *     history: [{ keyVersion, encryptedPrivateKey }],
 *     documents: [{ id, wrappedKeyOwner }],
 *     recoveryKit: { wrappedKek, kind, threshold?, shareCount? } | null }
 * The submission must cover exactly the caller's documents and retired keys, so a partial
 * re-key can never leave some items under the old KEK. The old kit is always discarded
 * because it seals the old KEK.
 */
recoveryRouter.post('/rekey', rekeyLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const { password, encryptedPrivateKey = null, history = [], documents = [], recoveryKit = null } = req.body ?? {};

  // Overwriting every wrapped key is irreversible: a stolen session alone must not be enough.
  if (!(await checkPassword(userId, password))) {
    audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'denied', details: { reason: 'bad_password' } });
    res.status(403).json({ error: 'Incorrect password.' });
    return;
  }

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

/**
 * POST /api/recovery/reset-vault   { password, confirm: "DELETE MY VAULT" }
 * Last resort when the vault can be opened by neither the previous password nor a recovery kit.
 * Those documents are already unreadable by anyone, so this frees the account to start over:
 * it deletes the caller's documents (and the shares on them), the incoming shares wrapped to the
 * lost key, the sharing keypair and its history, and the recovery kit. It cannot touch anyone
 * else's data. Requires the current password and an explicit confirmation phrase.
 */
export const RESET_VAULT_CONFIRMATION = 'DELETE MY VAULT';

recoveryRouter.post('/reset-vault', rekeyLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const { password, confirm } = req.body ?? {};
  if (typeof password !== 'string' || !password || confirm !== RESET_VAULT_CONFIRMATION) {
    audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: 'invalid_request' } });
    res.status(400).json({ error: 'Password and confirmation are required.' });
    return;
  }

  const db = getDatabase();
  if (!(await checkPassword(userId, password))) {
    audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'denied', details: { reason: 'bad_password' } });
    res.status(403).json({ error: 'Incorrect password.' });
    return;
  }

  let paths: string[] = [];
  let documents = 0;
  try {
    db.transaction(() => {
      const docs = db.prepare(`SELECT storage_path FROM documents WHERE owner_id = ?`).all(userId) as Array<{ storage_path: string }>;
      paths = docs.map((d) => d.storage_path);
      documents = docs.length;
      db.prepare(`DELETE FROM documents WHERE owner_id = ?`).run(userId); // cascades to outgoing shares
      db.prepare(`DELETE FROM document_shares WHERE recipient_id = ?`).run(userId);
      db.prepare(`DELETE FROM user_keypair_history WHERE user_id = ?`).run(userId);
      db.prepare(`DELETE FROM user_keypairs WHERE user_id = ?`).run(userId);
      db.prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId);
    })();
  } catch {
    audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: 'server_error' } });
    res.status(500).json({ error: 'Vault reset failed. No changes were made.' });
    return;
  }

  // Ciphertext files go after the commit; a leftover file is unreadable and unreferenced.
  for (const p of paths) {
    try {
      fs.unlinkSync(resolveStoragePath(p));
    } catch {
      // Already gone or not removable; the database no longer references it.
    }
  }

  audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'success', details: { documents } });
  res.json({ message: 'Vault reset.', documents });
});
