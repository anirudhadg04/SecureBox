import { Router, Response } from 'express';
import { getDatabase } from '../db.js';
import { requireVerifiedEmail } from '../emailVerification.js';
import { generateUuid, isValidKekEnvelopePayload } from '../crypto.js';
import { AuthenticatedRequest, requireAuth, requireCsrf } from '../middleware.js';
import { audit } from '../audit.js';
import { activeShare, LIVE_DOC, purgeSharedFiles, shareTtlMs, usedBytes } from '../retention.js';

export const sharingRouter = Router();

// Sending and receiving files needs a confirmed email. The account's own sharing keypair
// (/keypair...) stays available: it is set up during sign-up, before the link can be opened.
sharingRouter.use((req, res, next) => (req.path.startsWith('/keypair') ? next() : requireVerifiedEmail(req, res, next)));

interface EcPublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

function isEcPublicJwk(v: unknown): v is EcPublicJwk {
  const j = v as (Partial<EcPublicJwk> & { d?: unknown }) | null;
  return (
    !!j &&
    typeof j === 'object' &&
    j.kty === 'EC' &&
    j.crv === 'P-256' &&
    typeof j.x === 'string' &&
    typeof j.y === 'string' &&
    j.x.length <= 64 &&
    j.y.length <= 64 &&
    !('d' in j) // never accept private material in a "public" key
  );
}

function canonicalPublicJwk(j: EcPublicJwk): string {
  return JSON.stringify({ kty: j.kty, crv: j.crv, x: j.x, y: j.y });
}

function samePublicKey(storedJson: string, candidate: EcPublicJwk): boolean {
  try {
    const stored = JSON.parse(storedJson) as EcPublicJwk;
    return stored.x === candidate.x && stored.y === candidate.y && stored.crv === candidate.crv;
  } catch {
    return false;
  }
}

class RotationAbort extends Error {
  constructor(public readonly status: number, public readonly reason: string, message: string) {
    super(message);
  }
}

/**
 * GET /api/sharing/public-key/:username
 * Looks up a recipient's published ECDH public key (JWK) by username.
 */
sharingRouter.get('/public-key/:username', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const usernameParam = req.params.username;
  const targetUsername = (typeof usernameParam === 'string' ? usernameParam : '').trim().toLowerCase();
  const db = getDatabase();

  const user = await db.prepare(`
    SELECT u.id, u.username, k.public_key_jwk, k.key_version
    FROM users u
    JOIN user_keypairs k ON u.id = k.user_id
    WHERE lower(u.username) = ?
  `).get(targetUsername) as {
    id: string;
    username: string;
    public_key_jwk: string;
    key_version: number;
  } | undefined;

  if (!user) {
    res.status(404).json({ error: 'User does not exist or has not initialized a sharing keypair.' });
    return;
  }

  res.json({
    userId: user.id,
    username: user.username,
    publicKeyJwk: JSON.parse(user.public_key_jwk),
    keyVersion: user.key_version,
  });
});

/**
 * POST /api/sharing/keypair
 * Registers or updates the authenticated user's sharing keypair.
 * Stores public key in plaintext and user-encrypted private key.
 */
sharingRouter.post('/keypair', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const { publicKeyJwk, encryptedPrivateKey } = req.body;

  if (!isEcPublicJwk(publicKeyJwk) || !isValidKekEnvelopePayload(encryptedPrivateKey)) {
    audit(req, { userId, action: 'sharing.keypair_publish', resourceType: 'keypair', resourceId: userId, status: 'failure', details: { reason: 'invalid_envelope' } });
    res.status(400).json({ error: 'Public key JWK and a valid client-encrypted private key envelope are required.' });
    return;
  }

  const db = getDatabase();
  const now = Date.now();
  const existing = await db.prepare(`SELECT public_key_jwk, key_version, encrypted_private_key FROM user_keypairs WHERE user_id = ?`).get(userId) as
    | { public_key_jwk: string; key_version: number; encrypted_private_key: string }
    | undefined;

  if (existing) {
    // Only the private-key envelope may be re-written here (e.g. re-wrapped under a new KEK).
    // Replacing the public key would silently orphan every share wrapped to it: use /keypair/rotate.
    if (!samePublicKey(existing.public_key_jwk, publicKeyJwk)) {
      audit(req, { userId, action: 'sharing.keypair_publish', resourceType: 'keypair', resourceId: userId, status: 'denied', details: { reason: 'public_key_change_requires_rotation' } });
      res.status(409).json({ error: 'A sharing keypair already exists. Use key rotation to replace it.' });
      return;
    }
    // Only a legacy plaintext private key may be upgraded here. An existing envelope is never
    // overwritten, or a stolen session could replace it with garbage and lock the owner out.
    if (isValidKekEnvelopePayload(existing.encrypted_private_key)) {
      audit(req, { userId, action: 'sharing.keypair_publish', resourceType: 'keypair', resourceId: userId, status: 'denied', details: { reason: 'already_wrapped' } });
      res.status(409).json({ error: 'A sharing keypair already exists. Use key rotation to replace it.' });
      return;
    }
    await db.prepare(`UPDATE user_keypairs SET encrypted_private_key = ? WHERE user_id = ?`).run(encryptedPrivateKey, userId);
    audit(req, { userId, action: 'sharing.keypair_publish', resourceType: 'keypair', resourceId: userId, status: 'success', details: { version: existing.key_version, rewrap: true } });
    res.json({ message: 'Sharing keypair updated.', keyVersion: existing.key_version });
    return;
  }

  await db.prepare(`
    INSERT INTO user_keypairs (user_id, public_key_jwk, encrypted_private_key, key_version, created_at)
    VALUES (?, ?, ?, 1, ?)
  `).run(userId, canonicalPublicJwk(publicKeyJwk), encryptedPrivateKey, now);

  audit(req, { userId, action: 'sharing.keypair_publish', resourceType: 'keypair', resourceId: userId, status: 'success', details: { version: 1 } });
  res.json({ message: 'Sharing keypair registered successfully.', keyVersion: 1 });
});

/**
 * GET /api/sharing/keypair
 * Retrieves the authenticated user's own keypair (including encrypted private key).
 */
sharingRouter.get('/keypair', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const db = getDatabase();

  const keypair = await db.prepare(`
    SELECT public_key_jwk, encrypted_private_key, key_version
    FROM user_keypairs
    WHERE user_id = ?
  `).get(userId) as {
    public_key_jwk: string;
    encrypted_private_key: string;
    key_version: number;
  } | undefined;

  if (!keypair) {
    res.status(404).json({ error: 'Keypair not found.' });
    return;
  }

  res.json({
    publicKeyJwk: JSON.parse(keypair.public_key_jwk),
    encryptedPrivateKey: keypair.encrypted_private_key,
    keyVersion: keypair.key_version,
  });
});

/**
 * GET /api/sharing/keypair/history
 * Returns the caller's retired keypairs (private keys still KEK-encrypted) so the client can
 * open shares that were wrapped to an older public key.
 */
sharingRouter.get('/keypair/history', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const rows = await getDatabase().prepare(`
    SELECT key_version, public_key_jwk, encrypted_private_key, created_at, retired_at
    FROM user_keypair_history WHERE user_id = ? ORDER BY key_version DESC
  `).all(req.user!.id) as Array<{
    key_version: number;
    public_key_jwk: string;
    encrypted_private_key: string;
    created_at: number;
    retired_at: number;
  }>;
  res.json({
    keys: rows.map((r) => ({
      keyVersion: r.key_version,
      publicKeyJwk: JSON.parse(r.public_key_jwk),
      encryptedPrivateKey: r.encrypted_private_key,
      createdAt: r.created_at,
      retiredAt: r.retired_at,
    })),
  });
});

/**
 * POST /api/sharing/keypair/rotate
 * Atomically retires the current keypair (key_version N) into history, installs the new one as
 * N+1, and applies the client's re-wrapped copies of incoming shares so they bind to the new key.
 * Body: { publicKeyJwk, encryptedPrivateKey, expectedKeyVersion,
 *         rewrappedShares: [{ shareId, wrappedKeyRecipient, ephemeralPublicKeyJwk }] }
 * Shares not re-wrapped keep their old recipient_key_version and stay openable via history.
 */
sharingRouter.post('/keypair/rotate', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const { publicKeyJwk, encryptedPrivateKey, expectedKeyVersion, rewrappedShares = [] } = req.body ?? {};

  const validShares =
    Array.isArray(rewrappedShares) &&
    rewrappedShares.length <= 10_000 &&
    rewrappedShares.every(
      (r: any) =>
        r &&
        typeof r.shareId === 'string' &&
        typeof r.wrappedKeyRecipient === 'string' &&
        r.wrappedKeyRecipient.length > 0 &&
        r.wrappedKeyRecipient.length <= 512 &&
        isEcPublicJwk(r.ephemeralPublicKeyJwk)
    );

  if (!isEcPublicJwk(publicKeyJwk) || !isValidKekEnvelopePayload(encryptedPrivateKey) || !Number.isSafeInteger(expectedKeyVersion) || !validShares) {
    audit(req, { userId, action: 'sharing.keypair_rotate', resourceType: 'keypair', resourceId: userId, status: 'failure', details: { reason: 'invalid_request' } });
    res.status(400).json({ error: 'Invalid key rotation request.' });
    return;
  }

  const db = getDatabase();
  const now = Date.now();

  try {
    const newVersion = await db.transaction(async (db): Promise<number> => {
      const current = await db.prepare(`
        SELECT public_key_jwk, encrypted_private_key, key_version, created_at FROM user_keypairs WHERE user_id = ?
      `).get(userId) as { public_key_jwk: string; encrypted_private_key: string; key_version: number; created_at: number } | undefined;

      if (!current) throw new RotationAbort(404, 'no_keypair', 'No sharing keypair to rotate.');
      if (current.key_version !== expectedKeyVersion) {
        throw new RotationAbort(409, 'stale_version', 'Your keys changed in another session. Reload and try again.');
      }
      if (samePublicKey(current.public_key_jwk, publicKeyJwk)) {
        throw new RotationAbort(400, 'same_key', 'Rotation requires a new keypair.');
      }

      const next = current.key_version + 1;
      const updateShare = db.prepare(`
        UPDATE document_shares
        SET wrapped_key_recipient = ?, ephemeral_public_key_jwk = ?, recipient_key_version = ?
        WHERE id = ? AND recipient_id = ? AND archive_id IS NULL AND ${activeShare('document_shares')}
      `);
      for (const r of rewrappedShares as Array<{ shareId: string; wrappedKeyRecipient: string; ephemeralPublicKeyJwk: EcPublicJwk }>) {
        const result = await updateShare.run(r.wrappedKeyRecipient, canonicalPublicJwk(r.ephemeralPublicKeyJwk), next, r.shareId, userId);
        if (result.changes !== 1) {
          throw new RotationAbort(409, 'share_not_rewrappable', 'A share changed during rotation. Reload and try again.');
        }
      }

      await db.prepare(`
        INSERT INTO user_keypair_history (user_id, key_version, public_key_jwk, encrypted_private_key, created_at, retired_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(userId, current.key_version, current.public_key_jwk, current.encrypted_private_key, current.created_at, now);
      await db.prepare(`
        UPDATE user_keypairs SET public_key_jwk = ?, encrypted_private_key = ?, key_version = ?, created_at = ? WHERE user_id = ?
      `).run(canonicalPublicJwk(publicKeyJwk), encryptedPrivateKey, next, now, userId);
      return next;
    });

    audit(req, { userId, action: 'sharing.keypair_rotate', resourceType: 'keypair', resourceId: userId, status: 'success', details: { version: newVersion, rewrappedShares: rewrappedShares.length } });
    res.json({ keyVersion: newVersion, rewrappedShares: rewrappedShares.length });
  } catch (err) {
    if (err instanceof RotationAbort) {
      audit(req, { userId, action: 'sharing.keypair_rotate', resourceType: 'keypair', resourceId: userId, status: 'failure', details: { reason: err.reason } });
      res.status(err.status).json({ error: err.message });
      return;
    }
    audit(req, { userId, action: 'sharing.keypair_rotate', resourceType: 'keypair', resourceId: userId, status: 'failure', details: { reason: 'server_error' } });
    res.status(500).json({ error: 'Key rotation failed.' });
  }
});

/**
 * POST /api/sharing/share
 * Creates a recipient-bound document share grant.
 */
sharingRouter.post('/share', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const senderId = req.user!.id;
  const {
    documentId,
    recipientUsername,
    wrappedKeyRecipient,
    ephemeralPublicKeyJwk,
    recipientKeyVersion,
  } = req.body;

  if (
    typeof documentId !== 'string' ||
    typeof recipientUsername !== 'string' ||
    typeof wrappedKeyRecipient !== 'string' ||
    !wrappedKeyRecipient ||
    !ephemeralPublicKeyJwk ||
    !Number.isSafeInteger(recipientKeyVersion)
  ) {
    res.status(400).json({ error: 'Missing required sharing parameters.' });
    return;
  }

  const db = getDatabase();

  // Verify sender is owner of the document
  const doc = (await db
    .prepare(`SELECT d.id, d.name, d.ciphertext_size FROM documents d WHERE d.id = ? AND d.owner_id = ? AND ${LIVE_DOC}`)
    .get(documentId, senderId)) as { id: string; name: string; ciphertext_size: number } | undefined;
  if (!doc) {
    audit(req, { userId: senderId, action: 'sharing.share', resourceType: 'document', resourceId: String(documentId), status: 'denied', details: { reason: 'not_owner' } });
    res.status(404).json({ error: 'Document not found or you are not the owner.' });
    return;
  }

  // Look up recipient
  const recipient = await db.prepare(`
    SELECT u.id, u.username, u.storage_quota_bytes, k.key_version
    FROM users u LEFT JOIN user_keypairs k ON k.user_id = u.id
    WHERE lower(u.username) = ?
  `).get(recipientUsername.trim().toLowerCase()) as { id: string; username: string; storage_quota_bytes: number; key_version: number | null } | undefined;

  if (!recipient) {
    audit(req, { userId: senderId, action: 'sharing.share', resourceType: 'document', resourceId: documentId, status: 'failure', details: { reason: 'unknown_recipient' } });
    res.status(404).json({ error: 'Recipient username not found.' });
    return;
  }

  if (recipient.id === senderId) {
    audit(req, { userId: senderId, action: 'sharing.share', resourceType: 'document', resourceId: documentId, status: 'failure', details: { reason: 'self_share' } });
    res.status(400).json({ error: 'Cannot share a document with yourself.' });
    return;
  }

  // The key was wrapped to the public key the sender looked up. If the recipient has rotated
  // since, that wrap targets a retired key: refuse so the sender re-wraps to the current one.
  if (recipient.key_version === null || recipient.key_version !== recipientKeyVersion) {
    audit(req, { userId: senderId, action: 'sharing.share', resourceType: 'document', resourceId: documentId, status: 'failure', details: { reason: 'stale_recipient_key', requested: recipientKeyVersion, current: recipient.key_version } });
    res.status(409).json({ error: 'The recipient has rotated their sharing key. Look them up again and resend.' });
    return;
  }

  const shareId = generateUuid();
  const now = Date.now();
  // Shares expire so free hosting storage frees itself; see retention.purgeSharedFiles.
  const expiresAt = now + shareTtlMs();

  // A received file uses the recipient's storage while the share is active, so it must fit. The
  // capacity check, the replacement of an earlier share and the insert run in one transaction so
  // concurrent shares cannot jointly overfill the recipient. (The recipient can free the space at
  // any time by removing the share, so this cannot be used to lock someone out of their storage.)
  const fits = await db.transaction(async (db) => {
    const alreadyReceiving = await db
      .prepare(`SELECT 1 FROM document_shares s WHERE s.document_id = ? AND s.recipient_id = ? AND s.archive_id IS NULL AND ${activeShare('s')}`)
      .get(documentId, recipient.id);
    if (!alreadyReceiving && (await usedBytes(db, recipient.id)) + doc.ciphertext_size > recipient.storage_quota_bytes) return false;

    // Revoke any previous active share for this document and recipient
    await db.prepare(`
      UPDATE document_shares SET status = 'revoked', revoked_at = ?
      WHERE document_id = ? AND recipient_id = ? AND status = 'active'
    `).run(now, documentId, recipient.id);

    // Insert share
    await db.prepare(`
      INSERT INTO document_shares (
        id, document_id, sender_id, recipient_id, wrapped_key_recipient,
        ephemeral_public_key_jwk, permission, status, created_at, recipient_key_version, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'read', 'active', ?, ?, ?)
    `).run(
      shareId,
      documentId,
      senderId,
      recipient.id,
      wrappedKeyRecipient,
      JSON.stringify(ephemeralPublicKeyJwk),
      now,
      recipient.key_version,
      expiresAt
    );
    return true;
  });

  if (!fits) {
    audit(req, { userId: senderId, action: 'sharing.share', resourceType: 'document', resourceId: documentId, status: 'failure', details: { reason: 'recipient_storage_full' } });
    res.status(413).json({ error: 'The recipient does not have enough free storage to receive this file.' });
    return;
  }

  audit(req, { userId: senderId, action: 'sharing.share', resourceType: 'document_share', resourceId: shareId, status: 'success', details: { documentId, recipientId: recipient.id } });

  res.status(201).json({
    shareId,
    recipientUsername: recipient.username,
    recipientKeyVersion: recipient.key_version,
    createdAt: now,
    expiresAt,
  });
});

/**
 * GET /api/sharing/shared-with-me
 * Lists documents shared with the authenticated user.
 */
sharingRouter.get('/shared-with-me', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const db = getDatabase();

  const shares = await db.prepare(`
    SELECT 
      s.id AS share_id, s.document_id, s.wrapped_key_recipient, s.ephemeral_public_key_jwk,
      s.recipient_key_version, s.created_at AS shared_at, s.expires_at,
      u.username AS sender_username,
      d.name AS document_name, d.ciphertext_size, d.plaintext_size, d.mime_type, d.format_version, d.file_count
    FROM document_shares s
    JOIN documents d ON s.document_id = d.id
    JOIN users u ON s.sender_id = u.id
    WHERE s.recipient_id = ? AND s.archive_id IS NULL AND ${activeShare('s')} AND ${LIVE_DOC}
    ORDER BY s.created_at DESC
  `).all(userId) as Array<{
    share_id: string;
    document_id: string;
    wrapped_key_recipient: string;
    ephemeral_public_key_jwk: string;
    recipient_key_version: number;
    shared_at: number;
    expires_at: number | null;
    sender_username: string;
    document_name: string;
    ciphertext_size: number;
    plaintext_size: number;
    mime_type: string;
    format_version: number;
    file_count: number;
  }>;

  const formatted = shares.map((s) => ({
    ...s,
    ephemeralPublicKeyJwk: JSON.parse(s.ephemeral_public_key_jwk),
  }));

  res.json({ shares: formatted });
});

/**
 * GET /api/sharing/shared-by-me
 * Lists documents shared by the authenticated user to other users.
 */
sharingRouter.get('/shared-by-me', requireAuth, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const db = getDatabase();

  const shares = await db.prepare(`
    SELECT 
      s.id AS share_id, s.document_id, s.permission,
      CASE WHEN s.status = 'active' AND s.expires_at IS NOT NULL AND s.expires_at <= ? THEN 'expired' ELSE s.status END AS status,
      s.created_at AS shared_at, s.expires_at, d.share_only,
      u.username AS recipient_username,
      d.name AS document_name, d.ciphertext_size, d.plaintext_size, d.mime_type, d.format_version, d.file_count
    FROM document_shares s
    JOIN documents d ON s.document_id = d.id
    JOIN users u ON s.recipient_id = u.id
    WHERE s.sender_id = ? AND ${LIVE_DOC}
    ORDER BY s.created_at DESC
  `).all(Date.now(), userId) as Array<{
    share_id: string;
    document_id: string;
    status: string;
    permission: string;
    shared_at: number;
    expires_at: number | null;
    share_only: number;
    recipient_username: string;
    document_name: string;
    ciphertext_size: number;
    plaintext_size: number;
    mime_type: string;
    format_version: number;
    file_count: number;
  }>;

  res.json({ shares });
});

/**
 * POST /api/sharing/revoke
 * Revokes an existing document share.
 */
sharingRouter.post('/revoke', requireAuth, requireCsrf, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userId = req.user!.id;
  const { shareId } = req.body;

  if (!shareId) {
    res.status(400).json({ error: 'Share ID is required.' });
    return;
  }

  const db = getDatabase();

  // The sender / document owner can revoke a share, and the recipient can remove it from their
  // "Shared with me" (which frees the storage it uses on both sides).
  const share = await db.prepare(`
    SELECT s.id, s.document_id, s.sender_id, s.recipient_id, d.owner_id
    FROM document_shares s
    JOIN documents d ON s.document_id = d.id
    WHERE s.id = ? AND (s.sender_id = ? OR d.owner_id = ? OR s.recipient_id = ?)
  `).get(shareId, userId, userId, userId);

  if (!share) {
    audit(req, { userId, action: 'sharing.revoke', resourceType: 'document_share', resourceId: String(shareId), status: 'denied' });
    res.status(404).json({ error: 'Share grant not found or permission denied.' });
    return;
  }

  const now = Date.now();
  await db.prepare(`UPDATE document_shares SET status = 'revoked', revoked_at = ? WHERE id = ?`).run(now, shareId);

  // A file uploaded only to be sent has no purpose once its last share is revoked: remove it (and
  // its bytes) for good now, so the owner's storage is freed immediately rather than at the next
  // maintenance run. Vault files are untouched. Best effort: the revoke itself already succeeded.
  let filesRemoved = 0;
  try {
    filesRemoved = (await purgeSharedFiles(now, (share as { owner_id: string }).owner_id)).documents;
  } catch (err) {
    console.error('[SecureBox] Post-revoke cleanup failed:', err instanceof Error ? err.message : err);
  }

  audit(req, { userId, action: 'sharing.revoke', resourceType: 'document_share', resourceId: shareId, status: 'success', details: { filesRemoved } });
  res.json({ message: 'Document share grant revoked successfully.', filesRemoved });
});
