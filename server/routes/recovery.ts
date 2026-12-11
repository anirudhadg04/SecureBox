import { Router, Response } from 'express';
import { getDatabase, type Db } from '../db.js';
import { isValidKekEnvelopePayload } from '../crypto.js';
import { parseVaultKeyWrap, verifyUserCredential } from '../credentials.js';
import { createArchive, listArchives, restoreArchive, RetentionError } from '../retention.js';
import { notifySecurityEvent } from '../notify.js';
import { AuthenticatedRequest, createRateLimiter, requireAuth, requireCsrf } from '../middleware.js';
import { audit } from '../audit.js';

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
async function upsertKit(db: Db, userId: string, kit: ValidKit, now: number): Promise<void> {
  await db.prepare(`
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

/**
 * Verifies the caller's account credential (authKey, or the raw password for a legacy account);
 * required before irreversible key operations.
 */
const checkPassword = (userId: string, body: unknown): Promise<boolean> => verifyUserCredential(userId, body);

/**
 * GET /api/recovery/kit
 * Returns the caller's sealed KEK (useless without the offline recovery secret) and kit shape.
 */
recoveryRouter.get('/kit', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const row = await getDatabase().prepare(`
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
recoveryRouter.put('/kit', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const kit = parseKit(req.body);
  if (!kit) {
    audit(req, { userId, action: 'recovery.kit_create', resourceType: 'recovery_kit', resourceId: userId, status: 'failure', details: { reason: 'invalid_kit' } });
    res.status(400).json({ error: 'Invalid recovery kit.' });
    return;
  }
  const now = Date.now();
  const db = getDatabase();
  let written: boolean | 'replaced';
  try {
   written = await db.transaction(async (db): Promise<boolean | 'replaced'> => {
    if (req.body?.ifAbsent === true) {
      const existing = await db.prepare(`SELECT created_at, confirmed_at FROM recovery_kits WHERE user_id = ?`).get(userId) as
        | { created_at: number; confirmed_at: number | null }
        | undefined;
      if (existing && (existing.confirmed_at !== null || now - existing.created_at < PENDING_KIT_TTL_MS)) return false;
    }
    // A confirmed code is the user's way back in: keep it restorable instead of destroying it.
    const replacesConfirmed = !!await db.prepare(`SELECT 1 FROM recovery_kits WHERE user_id = ? AND confirmed_at IS NOT NULL`).get(userId);
    if (replacesConfirmed) await createArchive(db, userId, 'recovery_kit_replaced', ['kit'], { now });
    await upsertKit(db, userId, kit, now);
    return replacesConfirmed ? 'replaced' : true;
   });
  } catch (err) {
    if (sendRetentionError(res, err)) return;
    throw err;
  }
  if (!written) {
    res.status(409).json({ error: 'A recovery kit already exists.' });
    return;
  }
  if (written === 'replaced') notifySecurityEvent(userId, 'recovery_kit_replaced');
  audit(req, { userId, action: 'recovery.kit_create', resourceType: 'recovery_kit', resourceId: userId, status: 'success', details: { kind: kit.kind, threshold: kit.threshold, shareCount: kit.shareCount } });
  res.json({ message: 'Recovery kit saved.', kind: kit.kind });
});

/**
 * POST /api/recovery/kit/confirm   { wrappedKek }
 * Marks the kit as stored by the user. Identified by its sealed KEK so a stale tab can never
 * confirm a newer kit whose code it never showed.
 */
recoveryRouter.post('/kit/confirm', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const wrappedKek = req.body?.wrappedKek;
  if (typeof wrappedKek !== 'string' || !wrappedKek) {
    res.status(400).json({ error: 'wrappedKek required.' });
    return;
  }
  const result = await getDatabase()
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
recoveryRouter.delete('/kit', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const db = getDatabase();
  let outcome: { result: { changes: number }; confirmed: boolean };
  try {
    outcome = await db.transaction(async (db) => {
      const confirmed = !!await db.prepare(`SELECT 1 FROM recovery_kits WHERE user_id = ? AND confirmed_at IS NOT NULL`).get(userId);
      if (confirmed) await createArchive(db, userId, 'recovery_kit_replaced', ['kit']);
      return { result: await db.prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId), confirmed };
    });
  } catch (err) {
    if (sendRetentionError(res, err)) return;
    throw err;
  }
  const { result, confirmed } = outcome;
  if (confirmed) notifySecurityEvent(userId, 'recovery_kit_replaced');
  audit(req, { userId, action: 'recovery.kit_delete', resourceType: 'recovery_kit', resourceId: userId, status: result.changes ? 'success' : 'failure' });
  res.json({ message: result.changes ? 'Recovery kit deleted.' : 'No recovery kit existed.' });
});

/** Sends a RetentionError (e.g. the restore-point cap) as its status; returns false for other errors. */
function sendRetentionError(res: Response, err: unknown): boolean {
  if (!(err instanceof RetentionError)) return false;
  res.status(err.status).json({ error: err.message });
  return true;
}

class RekeyAbort extends Error {
  constructor(public readonly reason: string, message: string) {
    super(message);
  }
}

/**
 * POST /api/recovery/rekey
 * After the client recovers its old KEK (via the recovery secret) it re-wraps every stored key
 * under the KEK from the new password and submits them here in one atomic swap:
 *   { authKey | password,          // current account credential, verified here
 *     vaultKeyWrap?: { kdf, wrapped }, // moves the vault to a new random vault key (v2)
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
  const { encryptedPrivateKey = null, history = [], documents = [], recoveryKit = null } = req.body ?? {};
  const vaultKeyWrap = req.body?.vaultKeyWrap === undefined ? undefined : parseVaultKeyWrap(req.body.vaultKeyWrap);

  // Overwriting every wrapped key is irreversible: a stolen session alone must not be enough.
  if (!(await checkPassword(userId, req.body))) {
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

  if (!shapeOk || (recoveryKit !== null && !kit) || vaultKeyWrap === null) {
    audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: 'invalid_request' } });
    res.status(400).json({ error: 'Invalid re-key request.' });
    return;
  }

  const db = getDatabase();
  const now = Date.now();
  try {
    await db.transaction(async (db) => {
      const keypair = await db.prepare(`SELECT 1 FROM user_keypairs WHERE user_id = ?`).get(userId);
      if (!!keypair !== (encryptedPrivateKey !== null)) {
        throw new RekeyAbort('keypair_mismatch', 'Re-key must include exactly the current sharing private key.');
      }

      // Live and recently deleted documents; those in an archived vault keep their own keys.
      const ownedDocs = await db.prepare(`SELECT id FROM documents WHERE owner_id = ? AND archive_id IS NULL`).all(userId) as Array<{ id: string }>;
      const submittedDocs = new Set((documents as Array<{ id: string }>).map((d) => d.id));
      if (submittedDocs.size !== documents.length || submittedDocs.size !== ownedDocs.length || !ownedDocs.every((d) => submittedDocs.has(d.id))) {
        throw new RekeyAbort('document_set_mismatch', 'Re-key must cover every document in your vault. Reload and try again.');
      }

      const retired = await db.prepare(`SELECT key_version FROM user_keypair_history WHERE user_id = ?`).all(userId) as Array<{ key_version: number }>;
      const submittedHistory = new Set((history as Array<{ keyVersion: number }>).map((h) => h.keyVersion));
      if (submittedHistory.size !== history.length || submittedHistory.size !== retired.length || !retired.every((r) => submittedHistory.has(r.key_version))) {
        throw new RekeyAbort('history_set_mismatch', 'Re-key must cover every retired sharing key. Reload and try again.');
      }

      // Everything below is overwritten: keep the previous keys as a restore point.
      await createArchive(db, userId, 'rekey', ['wrap', 'kit', 'keys', 'docKeys'], { now });
      if (encryptedPrivateKey !== null) {
        await db.prepare(`UPDATE user_keypairs SET encrypted_private_key = ? WHERE user_id = ?`).run(encryptedPrivateKey, userId);
      }
      const updHistory = db.prepare(`UPDATE user_keypair_history SET encrypted_private_key = ? WHERE user_id = ? AND key_version = ?`);
      for (const h of history as Array<{ keyVersion: number; encryptedPrivateKey: string }>) {
        await updHistory.run(h.encryptedPrivateKey, userId, h.keyVersion);
      }
      const updDoc = db.prepare(`UPDATE documents SET wrapped_key_owner = ?, updated_at = ? WHERE id = ? AND owner_id = ? AND archive_id IS NULL`);
      for (const d of documents as Array<{ id: string; wrappedKeyOwner: string }>) {
        await updDoc.run(d.wrappedKeyOwner, now, d.id, userId);
      }

      if (vaultKeyWrap) {
        await db.prepare(`UPDATE users SET vault_key_wrap = ?, updated_at = ? WHERE id = ?`).run(JSON.stringify(vaultKeyWrap), now, userId);
      }

      await db.prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId);
      if (kit) await upsertKit(db, userId, kit, now);
    });
  } catch (err) {
    if (err instanceof RekeyAbort) {
      audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: err.reason } });
      res.status(409).json({ error: err.message });
      return;
    }
    if (sendRetentionError(res, err)) return;
    audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: 'server_error' } });
    res.status(500).json({ error: 'Re-key failed. No changes were made.' });
    return;
  }

  audit(req, { userId, action: 'recovery.rekey', resourceType: 'user', resourceId: userId, status: 'success', details: { documents: documents.length, retiredVersions: history.length, newKit: !!kit } });
  res.json({ message: 'Vault keys re-wrapped under your new password.', documents: documents.length, newKit: !!kit });
});

/**
 * POST /api/recovery/reset-vault   { authKey | password, confirm: "DELETE MY VAULT", vaultKeyWrap }
 * Last resort when the vault can be opened by neither the previous password nor a recovery kit:
 * starts an empty vault. The old one (documents, incoming shares, sharing keys, recovery kit and
 * sealed vault key) is moved into a restore point for 7 days rather than deleted, so a hijacked
 * account cannot destroy it. It cannot touch anyone else's data. Requires the current credential
 * and an explicit confirmation phrase.
 */
export const RESET_VAULT_CONFIRMATION = 'DELETE MY VAULT';

recoveryRouter.post('/reset-vault', rekeyLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const { confirm } = req.body ?? {};
  // The new, empty vault's key, sealed under the current password (null for a legacy account).
  const vaultKeyWrap = req.body?.vaultKeyWrap == null ? null : parseVaultKeyWrap(req.body.vaultKeyWrap);
  if (confirm !== RESET_VAULT_CONFIRMATION || (req.body?.vaultKeyWrap != null && !vaultKeyWrap)) {
    audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: 'invalid_request' } });
    res.status(400).json({ error: 'Password and confirmation are required.' });
    return;
  }

  const db = getDatabase();
  if (!(await checkPassword(userId, req.body))) {
    audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'denied', details: { reason: 'bad_password' } });
    res.status(403).json({ error: 'Incorrect password.' });
    return;
  }

  let documents = 0;
  try {
    await db.transaction(async (db) => {
      // Nothing is destroyed: documents, incoming shares and the old keys move into a restore
      // point, purged after 7 days. Anyone restoring it still needs the old password or code.
      const archiveId = await createArchive(db, userId, 'vault_reset', ['wrap', 'kit', 'keys'], { vault: true });
      documents = (await db.prepare(`SELECT document_count FROM vault_archives WHERE id = ?`).get(archiveId) as { document_count: number }).document_count;
      await db.prepare(`DELETE FROM user_keypair_history WHERE user_id = ?`).run(userId);
      await db.prepare(`DELETE FROM user_keypairs WHERE user_id = ?`).run(userId);
      await db.prepare(`DELETE FROM recovery_kits WHERE user_id = ?`).run(userId);
      await db.prepare(`UPDATE users SET vault_key_wrap = ? WHERE id = ?`).run(vaultKeyWrap ? JSON.stringify(vaultKeyWrap) : null, userId);
    });
  } catch (err) {
    audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'failure', details: { reason: err instanceof RetentionError ? 'restore_point_cap' : 'server_error' } });
    if (sendRetentionError(res, err)) return;
    res.status(500).json({ error: 'Vault reset failed. No changes were made.' });
    return;
  }

  notifySecurityEvent(userId, 'vault_reset');
  audit(req, { userId, action: 'recovery.reset_vault', resourceType: 'user', resourceId: userId, status: 'success', details: { documents } });
  res.json({ message: 'Vault reset. The previous vault can be restored for 7 days.', documents });
});

/**
 * PUT /api/recovery/vault-key-wrap   { authKey, vaultKeyWrap }
 * Re-seals the (unchanged) vault key under the current password, after the browser recovered it
 * with a recovery code or the previous password. Nothing else changes, and the recovery kit stays
 * valid because it seals the vault key itself. Only for v2 vaults.
 */
recoveryRouter.put('/vault-key-wrap', rekeyLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const vaultKeyWrap = parseVaultKeyWrap(req.body?.vaultKeyWrap);
  if (!vaultKeyWrap) {
    res.status(400).json({ error: 'Invalid vault key.' });
    return;
  }
  if (!(await checkPassword(userId, req.body))) {
    audit(req, { userId, action: 'recovery.vault_rewrap', resourceType: 'user', resourceId: userId, status: 'denied', details: { reason: 'bad_password' } });
    res.status(403).json({ error: 'Incorrect password.' });
    return;
  }
  const db = getDatabase();
  let changed: boolean;
  try {
    changed = await db.transaction(async (db) => {
      if (!await db.prepare(`SELECT 1 FROM users WHERE id = ? AND vault_key_wrap IS NOT NULL`).get(userId)) return false;
      await createArchive(db, userId, 'vault_key_resealed', ['wrap']);
      await db.prepare(`UPDATE users SET vault_key_wrap = ?, updated_at = ? WHERE id = ?`).run(JSON.stringify(vaultKeyWrap), Date.now(), userId);
      return true;
    });
  } catch (err) {
    if (sendRetentionError(res, err)) return;
    throw err;
  }
  if (!changed) {
    res.status(409).json({ error: 'This vault has not been upgraded yet.' });
    return;
  }
  notifySecurityEvent(userId, 'vault_resealed');
  audit(req, { userId, action: 'recovery.vault_rewrap', resourceType: 'user', resourceId: userId, status: 'success' });
  res.json({ message: 'Vault key re-sealed under your current password.' });
});

/**
 * GET /api/recovery/archives
 * Restore points from the last 7 days: earlier vaults and key material that an operation replaced.
 */
recoveryRouter.get('/archives', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  res.json({ archives: await listArchives(req.user!.id) });
});

/**
 * POST /api/recovery/archives/:id/restore   { authKey | password }
 * Swaps a restore point back in; what it replaces becomes a new restore point. Needs the current
 * credential: it changes which keys protect the vault.
 */
recoveryRouter.post('/archives/:id/restore', rekeyLimiter, requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const archiveId = String(req.params.id);
  if (!(await checkPassword(userId, req.body))) {
    audit(req, { userId, action: 'recovery.archive_restore', resourceType: 'vault_archive', resourceId: archiveId, status: 'denied', details: { reason: 'bad_password' } });
    res.status(403).json({ error: 'Incorrect password.' });
    return;
  }
  try {
    const result = await restoreArchive(userId, archiveId);
    audit(req, { userId, action: 'recovery.archive_restore', resourceType: 'vault_archive', resourceId: archiveId, status: 'success', details: { documents: result.restoredDocuments } });
    notifySecurityEvent(userId, 'vault_restored');
    res.json({ message: 'Restored.', documents: result.restoredDocuments, replacedBy: result.replacedBy });
  } catch (err) {
    const status = err instanceof RetentionError ? err.status : 500;
    audit(req, { userId, action: 'recovery.archive_restore', resourceType: 'vault_archive', resourceId: archiveId, status: 'failure', details: { reason: status === 404 ? 'not_found' : 'server_error' } });
    res.status(status).json({ error: err instanceof RetentionError ? err.message : 'Restore failed. No changes were made.' });
  }
});
