import React, { useState } from 'react';
import { Send, UserCheck, X, Users } from 'lucide-react';
import { api } from '../../services/api';
import { Banner } from '../components/common/Banner';
import { wrapKeyForRecipient, wrapOwnerKeyWithKek } from '../../core/crypto/sharingKeyUtils';
import { parseKeyFromInput } from '../../core/crypto/keyUtils';
import { useAuth } from '../context/AuthContext';
import { useModalA11y } from '../hooks/useModalA11y';

interface SendDecryptionKeyModalProps {
  documentName: string;
  keyHex: string;
  docId: string | null;
  encryptedSbox?: Blob | null;
  plaintextSize?: number;
  formatVersion?: number;
  fileCount?: number;
  /** The encrypted file was uploaded to be sent (not into the vault). */
  onDocUploadedForSharing?: (id: string) => void;
  onClose: () => void;
  onShareCreated?: () => void;
}

export const SendDecryptionKeyModal: React.FC<SendDecryptionKeyModalProps> = ({
  documentName,
  keyHex,
  docId,
  encryptedSbox,
  plaintextSize,
  formatVersion,
  fileCount,
  onDocUploadedForSharing,
  onClose,
  onShareCreated,
}) => {
  const [recipientUsername, setRecipientUsername] = useState('');
  const [confirmedRecipient, setConfirmedRecipient] = useState<{
    userId: string;
    username: string;
    publicKeyJwk: JsonWebKey;
    keyVersion: number;
  } | null>(null);

  const { user, masterKek } = useAuth();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<boolean>(false);
  // Set when this send uploaded the file (send-only, so it expires with the share).
  const [uploadedForSharing, setUploadedForSharing] = useState<boolean>(false);
  const dialogRef = useModalA11y<HTMLDivElement>(onClose);

  // Look up recipient by username (verifying backend identity and public key)
  const handleLookupRecipient = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!recipientUsername.trim()) return;
    setError(null);
    setLoading(true);
    try {
      const res = await api.getRecipientPublicKey(recipientUsername.trim());
      setConfirmedRecipient(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'User not found or has not published a sharing key.');
      setConfirmedRecipient(null);
    } finally {
      setLoading(false);
    }
  };

  // Wrap key for recipient and register grant
  const handleSendKey = async () => {
    if (!confirmedRecipient || !keyHex.trim()) return;

    setError(null);
    setLoading(true);

    try {
      let activeDocId = docId;

      // Upload the encrypted file for the recipient. It stays out of the vault and is removed
      // once its share expires (7 days), unless the user also saves it to the vault.
      if (!activeDocId) {
        if (!encryptedSbox) {
          throw new Error('Encrypted document data not found in memory. Please save document to vault first.');
        }
        if (!user || !masterKek) {
          throw new Error('Your vault keys are locked. Please unlock your vault with your password in My Vault first.');
        }

        const wrappedKeyOwner = await wrapOwnerKeyWithKek(keyHex.trim(), masterKek, user.id);

        const uploadRes = await api.uploadDocumentBinary(encryptedSbox, {
          name: documentName,
          plaintextSize: typeof plaintextSize === 'number' ? plaintextSize : encryptedSbox.size,
          formatVersion: formatVersion === 2 || formatVersion === 3 ? formatVersion : 1,
          fileCount: fileCount || 1,
          wrappedKeyOwner,
          purpose: 'share',
        });

        activeDocId = uploadRes.id;
        setUploadedForSharing(true);
        onDocUploadedForSharing?.(uploadRes.id);
      }

      const cryptoKey = await parseKeyFromInput(keyHex.trim());
      const rawKeyBuffer = await crypto.subtle.exportKey('raw', cryptoKey);
      const rawKeyBytes = new Uint8Array(rawKeyBuffer);

      // Context info bound to actual document UUID and recipient user ID
      const contextInfo = `doc:${activeDocId}:recipient:${confirmedRecipient.userId}:v1`;

      const { ephemeralPublicKeyJwk, wrappedKeyBase64 } = await wrapKeyForRecipient(
        rawKeyBytes,
        confirmedRecipient.publicKeyJwk,
        contextInfo
      );

      await api.shareDocument({
        documentId: activeDocId,
        recipientUsername: confirmedRecipient.username,
        wrappedKeyRecipient: wrappedKeyBase64,
        ephemeralPublicKeyJwk,
        recipientKeyVersion: confirmedRecipient.keyVersion,
      });

      setSuccess(true);
      if (onShareCreated) {
        onShareCreated();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to wrap and send decryption key.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div ref={dialogRef} className="modal-card panel-card" role="dialog" aria-modal="true" aria-labelledby="send-key-title">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Users size={20} aria-hidden="true" color="var(--border-focus)" />
            <h3 id="send-key-title" style={{ fontSize: '1.2rem', fontWeight: 600, margin: 0 }}>
              Send Decryption Key to Collaborator
            </h3>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} aria-label="Close modal">
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        {error && <Banner variant="error" title="Error">{error}</Banner>}

        {success ? (
          <div>
            <Banner variant="success" title="Decryption Key Delivered">
              The 256-bit AES key for <strong>{documentName}</strong> was wrapped specifically for{' '}
              <strong>@{confirmedRecipient?.username}</strong>. Only their private key can decrypt it.
              {uploadedForSharing && ' They can download it for 7 days; after that the encrypted copy is deleted from the server.'}
            </Banner>
            <div style={{ marginTop: '20px', textAlign: 'right' }}>
              <button type="button" className="btn btn-primary" onClick={onClose}>
                Done
              </button>
            </div>
          </div>
        ) : (
          <div>
            <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginBottom: '16px' }}>
              Add a collaborator by username to securely deliver the 256-bit decryption key for <strong>{documentName}</strong>.
            </p>

            {!confirmedRecipient ? (
              <form onSubmit={handleLookupRecipient}>
                <div className="form-group" style={{ marginBottom: '16px' }}>
                  <label className="form-label" htmlFor="collab-username-input">
                    Search by username
                  </label>
                  <div style={{ display: 'flex', gap: '8px' }}>
                    <input
                      id="collab-username-input"
                      type="text"
                      required
                      className="form-input"
                      placeholder=""
                      value={recipientUsername}
                      onChange={(e) => setRecipientUsername(e.target.value)}
                      disabled={loading}
                      style={{ flex: 1 }}
                    />
                    <button type="submit" className="btn btn-primary" disabled={loading || !recipientUsername.trim()}>
                      <UserCheck size={16} aria-hidden="true" />
                      <span>{loading ? 'Searching...' : 'Find'}</span>
                    </button>
                  </div>
                </div>
              </form>
            ) : (
              <div>
                {/* Collaborator Badge card (GitHub-like) */}
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '12px 16px',
                    background: 'var(--bg-subtle)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 'var(--radius-md)',
                    marginBottom: '16px',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                    <div
                      style={{
                        width: '36px',
                        height: '36px',
                        borderRadius: '50%',
                        background: 'linear-gradient(135deg, rgb(var(--acc-rgb)), rgb(var(--acc-deep-rgb)))',
                        color: '#fff',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        fontWeight: 600,
                        fontSize: '1rem',
                      }}
                    >
                      {confirmedRecipient.username.charAt(0).toUpperCase()}
                    </div>
                    <div>
                      <div style={{ fontWeight: 600, fontSize: '0.95rem' }}>@{confirmedRecipient.username}</div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Verified Public Key (P-256)</div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => { setConfirmedRecipient(null); setRecipientUsername(''); }}
                    disabled={loading}
                  >
                    Change
                  </button>
                </div>

                <Banner variant="info" title="Zero-Knowledge Key Wrapping">
                  The document's 256-bit AES key will be encrypted in your browser using ECDH key agreement. The server never sees the raw key.
                </Banner>

                <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '8px', marginTop: '20px' }}>
                  <button type="button" className="btn btn-secondary" onClick={onClose} disabled={loading}>
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={handleSendKey}
                    disabled={loading}
                  >
                    <Send size={16} aria-hidden="true" />
                    <span>{loading ? 'Encrypting & Sending...' : 'Send decryption key'}</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
