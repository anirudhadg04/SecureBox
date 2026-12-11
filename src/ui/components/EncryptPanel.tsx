import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { Lock, Download, Copy, Check, ShieldAlert, RotateCcw, X, File as FileIcon, HardDrive, Send } from 'lucide-react';
import { encryptDocument } from '../../core/crypto/service';
import { encryptArchive } from '../../core/archive/archiveService';
import { exportKeyBackup, exportKeyToHex } from '../../core/crypto/keyUtils';
import { wrapOwnerKeyWithKek } from '../../core/crypto/sharingKeyUtils';
import { FileDropzone, formatFileSize } from './common/FileDropzone';
import { Banner } from './common/Banner';
import { toast } from './common/Toast';
import { useAuth } from '../context/AuthContext';
import { api } from '../../services/api';
import { SendDecryptionKeyModal } from './SendDecryptionKeyModal';
import { UnlockVaultDialog } from './VaultLockScreen';
import { CHUNKED_THRESHOLD_BYTES, encryptFileChunked } from '../../core/envelope/chunkedEnvelope';

interface EncryptPanelProps {
  onRequireRegister?: () => void;
  searchFilter?: string;
}

export const EncryptPanel: React.FC<EncryptPanelProps> = ({ onRequireRegister, searchFilter = '' }) => {
  const [files, setFiles] = useState<File[]>([]);
  const [archiveName, setArchiveName] = useState<string>('securebox-archive');
  const [status, setStatus] = useState<'idle' | 'processing' | 'success' | 'error'>('idle');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [encryptedBlobUrl, setEncryptedBlobUrl] = useState<string | null>(null);
  const [downloadFilename, setDownloadFilename] = useState<string>('');
  const [keyHex, setKeyHex] = useState<string>('');
  const [keyBackupJson, setKeyBackupJson] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<boolean>(false);
  const [encryptedSummary, setEncryptedSummary] = useState<{ fileCount: number; totalSize: number } | null>(null);

  // Encrypted .sbox artifact (kept as a Blob so large chunked outputs are never one buffer)
  const [encryptedSbox, setEncryptedSbox] = useState<Blob | null>(null);
  const [encryptedFormat, setEncryptedFormat] = useState<1 | 2 | 3>(1);
  const [savedDocId, setSavedDocId] = useState<string | null>(null);
  const [savedToVault, setSavedToVault] = useState<boolean>(false);
  const [savingToVault, setSavingToVault] = useState<boolean>(false);
  const [showSendKeyModal, setShowSendKeyModal] = useState<boolean>(false);

  const { user, sessionEpoch, masterKek } = useAuth();

  // SEC-06: Revoke object URL on component unmount and when URL changes
  useEffect(() => {
    return () => {
      if (encryptedBlobUrl) {
        URL.revokeObjectURL(encryptedBlobUrl);
      }
    };
  }, [encryptedBlobUrl]);

  // Teardown sensitive state immediately when sessionEpoch changes (logout, session expiry, or account switch)
  useEffect(() => {
    handleReset();
  }, [sessionEpoch, user?.id]);

  const handleFilesSelect = (newFiles: File[]) => {
    setFiles((prev) => [...prev, ...newFiles]);
  };

  const handleRemoveFile = (index: number) => {
    setFiles((prev) => prev.filter((_, i) => i !== index));
  };

  const handleClearAll = () => {
    setFiles([]);
  };

  const totalSize = files.reduce((acc, f) => acc + f.size, 0);

  const handleEncrypt = async () => {
    if (files.length === 0 || status === 'processing') return;

    setStatus('processing');
    setErrorMessage(null);

    try {
      if (files.length === 1 && files[0].size >= CHUNKED_THRESHOLD_BYTES) {
        // Large single file: chunked envelope v3, read and encrypted slice by slice
        const file = files[0];
        const result = await encryptFileChunked(file, {
          originalName: file.name,
          mimeType: file.type || 'application/octet-stream',
          size: file.size,
        });

        const hex = await exportKeyToHex(result.key);
        const backup = await exportKeyBackup(result.key);

        setEncryptedBlobUrl(URL.createObjectURL(result.sboxBlob));
        setDownloadFilename(`${file.name}.sbox`);
        setKeyHex(hex);
        setKeyBackupJson(JSON.stringify(backup, null, 2));
        setEncryptedSummary({ fileCount: 1, totalSize: file.size });
        setEncryptedSbox(result.sboxBlob);
        setEncryptedFormat(3);
        setStatus('success');
      } else if (files.length === 1) {
        // Single file encryption (Envelope v1)
        const file = files[0];
        const buffer = await file.arrayBuffer();
        const fileBytes = new Uint8Array(buffer);

        const result = await encryptDocument(fileBytes, {
          originalName: file.name,
          mimeType: file.type || 'application/octet-stream',
          size: file.size,
        });

        const hex = await exportKeyToHex(result.key);
        const backup = await exportKeyBackup(result.key);

        const sboxBlob = new Blob([result.sboxBytes as unknown as BlobPart], {
          type: 'application/octet-stream',
        });
        const url = URL.createObjectURL(sboxBlob);

        setEncryptedBlobUrl(url);
        setDownloadFilename(`${file.name}.sbox`);
        setKeyHex(hex);
        setKeyBackupJson(JSON.stringify(backup, null, 2));
        setEncryptedSummary({ fileCount: 1, totalSize: file.size });
        setEncryptedSbox(sboxBlob);
        setEncryptedFormat(1);
        setStatus('success');
      } else {
        // Multi-file collection encryption (Envelope v2)
        const inputFiles = await Promise.all(
          files.map(async (file) => ({
            path: file.name,
            data: new Uint8Array(await file.arrayBuffer()),
            mimeType: file.type || 'application/octet-stream',
          }))
        );

        const safeArchiveName = archiveName.trim() || 'securebox-archive';
        const result = await encryptArchive(inputFiles, safeArchiveName);

        const hex = await exportKeyToHex(result.key);
        const backup = await exportKeyBackup(result.key);

        const sboxBlob = new Blob([result.sboxBytes as unknown as BlobPart], {
          type: 'application/octet-stream',
        });
        const url = URL.createObjectURL(sboxBlob);

        setEncryptedBlobUrl(url);
        setDownloadFilename(`${safeArchiveName}.sbox`);
        setKeyHex(hex);
        setKeyBackupJson(JSON.stringify(backup, null, 2));
        setEncryptedSummary({ fileCount: files.length, totalSize });
        setEncryptedSbox(sboxBlob);
        setEncryptedFormat(2);
        setStatus('success');
      }
    } catch (err) {
      setStatus('error');
      setErrorMessage(err instanceof Error ? err.message : 'An error occurred during encryption.');
    }
  };

  const handleCopyKey = async () => {
    if (!keyHex) return;
    try {
      await navigator.clipboard.writeText(keyHex);
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 2500);
    } catch {
      setCopiedKey(false);
    }
  };

  const handleDownloadKeyFile = () => {
    if (!keyBackupJson) return;
    const blob = new Blob([keyBackupJson], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    const keyFileName = downloadFilename ? `${downloadFilename.replace(/\.sbox$/i, '')}.key` : 'securebox.key';
    a.download = keyFileName;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const [unlockPromptOpen, setUnlockPromptOpen] = useState(false);

  const saveAfterUnlockRef = React.useRef<(() => void) | null>(null);
  const handleSaveToVault = async () => {
    if (!encryptedSbox || !user || savedToVault || savingToVault) return;
    if (!masterKek) {
      // Ask for the password right here; saving continues once the vault is open.
      setUnlockPromptOpen(true);
      return;
    }
    setSavingToVault(true);
    try {
      if (savedDocId) {
        // Already uploaded to send it: keep that copy instead of uploading again.
        await api.keepDocument(savedDocId);
        setSavedToVault(true);
        window.dispatchEvent(new CustomEvent('securebox:shares-updated'));
        return;
      }
      const wrappedKeyOwner = await wrapOwnerKeyWithKek(keyHex, masterKek, user.id);

      const uploadRes = await api.uploadDocumentBinary(encryptedSbox, {
        name: downloadFilename.replace(/\.sbox$/i, ''),
        plaintextSize: encryptedSummary?.totalSize ?? encryptedSbox.size,
        formatVersion: encryptedFormat,
        fileCount: encryptedSummary?.fileCount || 1,
        wrappedKeyOwner,
      });

      setSavedDocId(uploadRes.id);
      setSavedToVault(true);
      window.dispatchEvent(new CustomEvent('securebox:shares-updated'));
    } catch (err) {
      alert(err instanceof Error ? err.message : 'Failed to save to vault.');
    } finally {
      setSavingToVault(false);
    }
  };

  const handleReset = () => {
    if (encryptedBlobUrl) {
      URL.revokeObjectURL(encryptedBlobUrl);
    }
    setFiles([]);
    setArchiveName('securebox-archive');
    setStatus('idle');
    setErrorMessage(null);
    setEncryptedBlobUrl(null);
    setDownloadFilename('');
    setKeyHex('');
    setKeyBackupJson('');
    setCopiedKey(false);
    setEncryptedSummary(null);
    setEncryptedSbox(null);
    setEncryptedFormat(1);
    setSavedDocId(null);
    setSavedToVault(false);
    setSavingToVault(false);
    setShowSendKeyModal(false);
  };

  saveAfterUnlockRef.current = () => void handleSaveToVault();

  useEffect(() => {
    if (status !== 'success') return;
    const count = encryptedSummary?.fileCount ?? 1;
    toast({
      variant: 'success',
      title: 'Encryption complete',
      message: `${count} ${count === 1 ? 'file' : 'files'} sealed with AES-256-GCM`,
    });
  }, [status]);

  return (
    <div className="panel-card">
      <div className="panel-header has-icon">
        <span className="panel-icon" aria-hidden="true">
          <Lock size={22} />
        </span>
        <div>
          <h2 className="panel-title">Encrypt documents</h2>
          <p className="panel-subtitle">
            Encrypt single files or collections into an authenticated <code>.sbox</code> container using AES-256-GCM.
          </p>
        </div>
      </div>

      {status === 'error' && (
        <Banner variant="error" title="Encryption Failed">
          {errorMessage || 'Unable to encrypt files. Please verify selection and try again.'}
        </Banner>
      )}

      {status !== 'success' ? (
        <div>
          <FileDropzone
            onFilesSelect={handleFilesSelect}
            multiple={true}
            label="Select file(s) to encrypt"
            hint="Drag & drop or click to select files"
            disabled={status === 'processing'}
          />

          {files.length > 0 && (
            <div style={{ marginTop: '20px' }}>
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: '12px',
                  paddingBottom: '8px',
                  borderBottom: '1px solid var(--border-subtle)',
                }}
              >
                <div>
                  <strong>{files.length} {files.length === 1 ? 'file' : 'files'} selected</strong>
                  <span style={{ color: 'var(--text-muted)', marginLeft: '8px', fontSize: '0.875rem' }}>
                    (Total: {formatFileSize(totalSize)})
                  </span>
                </div>
                <div style={{ display: 'flex', gap: '8px' }}>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={handleClearAll}
                    disabled={status === 'processing'}
                  >
                    Clear All
                  </button>
                </div>
              </div>

              {files.length > 1 && (
                <div className="form-group" style={{ marginBottom: '16px' }}>
                  <label className="form-label" htmlFor="archive-name-input">
                    Archive Name
                  </label>
                  <input
                    id="archive-name-input"
                    type="text"
                    className="form-input"
                    value={archiveName}
                    onChange={(e) => setArchiveName(e.target.value)}
                    placeholder="securebox-archive"
                    disabled={status === 'processing'}
                  />
                  <p className="form-help">
                    The collection will be encrypted into <code>{archiveName || 'securebox-archive'}.sbox</code>.
                  </p>
                </div>
              )}

              {/* Selected Files List */}
              {(() => {
                const query = searchFilter.trim().toLowerCase();
                const displayedFiles = files
                  .map((f, originalIndex) => ({ f, originalIndex }))
                  .filter(({ f }) => !query || f.name.toLowerCase().includes(query));

                if (displayedFiles.length === 0 && files.length > 0) {
                  return (
                    <div style={{ padding: '16px', textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.875rem' }}>
                      No selected files match &quot;{searchFilter}&quot;.
                    </div>
                  );
                }

                return (
                  <div
                    style={{
                      maxHeight: '220px',
                      overflowY: 'auto',
                      border: '1px solid var(--border-subtle)',
                      borderRadius: 'var(--radius-md)',
                      marginBottom: '16px',
                    }}
                    role="region"
                    aria-label="List of selected files"
                  >
                    {displayedFiles.map(({ f, originalIndex }, idx) => (
                      <div
                        key={`${f.name}-${originalIndex}`}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          padding: '8px 12px',
                          borderBottom: idx < displayedFiles.length - 1 ? '1px solid var(--border-subtle)' : 'none',
                          backgroundColor: idx % 2 === 0 ? 'var(--bg-card)' : 'var(--bg-subtle)',
                        }}
                      >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', overflow: 'hidden' }}>
                      <FileIcon size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
                      <span
                        style={{
                          fontSize: '0.875rem',
                          fontWeight: 500,
                          textOverflow: 'ellipsis',
                          overflow: 'hidden',
                          whiteSpace: 'nowrap',
                        }}
                        title={f.name}
                      >
                        {f.name}
                      </span>
                      <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', flexShrink: 0 }}>
                        ({formatFileSize(f.size)})
                      </span>
                    </div>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => handleRemoveFile(originalIndex)}
                      disabled={status === 'processing'}
                      aria-label={`Remove ${f.name}`}
                      style={{ padding: '2px 6px', height: '24px' }}
                    >
                      <X size={14} aria-hidden="true" />
                    </button>
                  </div>
                ))}
              </div>
            );
          })()}

              {totalSize > 250 * 1024 * 1024 && (
                <Banner variant="warning" title="Memory Warning">
                  Total file size ({formatFileSize(totalSize)}) exceeds 250 MB. Processing large files in browser memory may cause performance degradation or tab memory limits.
                </Banner>
              )}

              <div style={{ marginTop: '16px' }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleEncrypt}
                  disabled={files.length === 0 || status === 'processing'}
                >
                  <Lock size={18} aria-hidden="true" />
                  <span>
                    {status === 'processing'
                      ? 'Encrypting payload...'
                      : files.length > 1
                      ? `Encrypt Collection (${files.length} files)`
                      : 'Encrypt File'}
                  </span>
                </button>
              </div>
            </div>
          )}
        </div>
      ) : (
        <div>
          <Banner variant="success" title="Encryption Complete">
            {encryptedSummary && encryptedSummary.fileCount > 1 ? (
              <div>
                Collection containing <strong>{encryptedSummary.fileCount} files</strong> ({formatFileSize(encryptedSummary.totalSize)})
                was packaged into an authenticated <code>.sbox</code> archive.
              </div>
            ) : (
              <div>Your document was securely packaged into an authenticated <code>.sbox</code> container.</div>
            )}
          </Banner>

          <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap', margin: '20px 0' }}>
            {encryptedBlobUrl && (
              <a
                href={encryptedBlobUrl}
                download={downloadFilename}
                className="btn btn-primary"
                role="button"
              >
                <Download size={18} aria-hidden="true" />
                <span>Download Encrypted File ({downloadFilename})</span>
              </a>
            )}

            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleDownloadKeyFile}
            >
              <Download size={18} aria-hidden="true" />
              <span>Download Key Backup (.key)</span>
            </button>

            {user && (
              <button
                type="button"
                className="btn btn-secondary"
                onClick={handleSaveToVault}
                disabled={savedToVault || savingToVault}
              >
                {savedToVault ? <Check size={18} aria-hidden="true" color="var(--state-success-text)" /> : <HardDrive size={18} aria-hidden="true" />}
                <span>{savedToVault ? 'Saved to Vault' : savingToVault ? 'Saving...' : 'Save to Private Vault'}</span>
              </button>
            )}
          </div>

          <div className="form-group" style={{ marginTop: '24px' }}>
            <label className="form-label" htmlFor="encryption-key-hex">
              Decryption Key (256-bit Hex)
            </label>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <input
                id="encryption-key-hex"
                type="text"
                readOnly
                value={keyHex}
                className="form-input"
                aria-label="Generated 256-bit AES encryption key in hex"
              />
              <button
                type="button"
                className="btn btn-secondary"
                onClick={handleCopyKey}
                aria-label="Copy key to clipboard"
                title="Copy key to clipboard"
                style={{ minWidth: '110px', whiteSpace: 'nowrap', flexShrink: 0 }}
              >
                {copiedKey ? <Check size={18} aria-hidden="true" /> : <Copy size={18} aria-hidden="true" />}
                <span>{copiedKey ? 'Copied' : 'Copy'}</span>
              </button>

              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  if (!user) {
                    if (onRequireRegister) onRequireRegister();
                  } else {
                    setShowSendKeyModal(true);
                  }
                }}
                aria-label="Send decryption key to username collaborator"
                title="Send decryption key to collaborator"
                style={{ minWidth: '110px', whiteSpace: 'nowrap', flexShrink: 0 }}
              >
                <Send size={18} aria-hidden="true" />
                <span>Send Key</span>
              </button>
            </div>
            <p className="form-help">
              This key is required to decrypt your file later. SecureBox stores no copy. {user ? 'You can also send it directly to a collaborator by username.' : 'Register an account to send keys directly to collaborators.'}
            </p>
          </div>

          <Banner variant="warning" title="Important Key Custody Notice">
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '8px' }}>
              <ShieldAlert size={20} aria-hidden="true" style={{ flexShrink: 0, marginTop: '2px' }} />
              <div>
                There is <strong>no key recovery or password reset</strong>. If you lose this key, the encrypted file
                cannot be recovered. Anyone with this key can decrypt the file.
              </div>
            </div>
          </Banner>

          <div style={{ marginTop: '24px', borderTop: '1px solid var(--border-subtle)', paddingTop: '16px' }}>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={handleReset}
            >
              <RotateCcw size={16} aria-hidden="true" />
              <span>Encrypt Another File or Collection</span>
            </button>
          </div>
        </div>
      )}

      {unlockPromptOpen && createPortal(
        <UnlockVaultDialog
          onClose={() => setUnlockPromptOpen(false)}
          onUnlocked={() => {
            setUnlockPromptOpen(false);
            // masterKek arrives on the next render; retry the save then.
            setTimeout(() => saveAfterUnlockRef.current?.(), 0);
          }}
        />,
        document.body
      )}

      {showSendKeyModal && createPortal(
        <SendDecryptionKeyModal
          documentName={downloadFilename.replace(/\.sbox$/i, '') || 'Document'}
          keyHex={keyHex}
          docId={savedDocId}
          encryptedSbox={encryptedSbox}
          plaintextSize={encryptedSummary?.totalSize ?? encryptedSbox?.size ?? 0}
          formatVersion={encryptedFormat}
          fileCount={encryptedSummary?.fileCount || 1}
          onDocUploadedForSharing={(id) => setSavedDocId(id)}
          onClose={() => setShowSendKeyModal(false)}
          onShareCreated={() => {
            window.dispatchEvent(new CustomEvent('securebox:shares-updated'));
          }}
        />,
        document.body
      )}
    </div>
  );
};



