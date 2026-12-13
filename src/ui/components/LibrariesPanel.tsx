import React, { useCallback, useEffect, useId, useState } from 'react';
import {
  Layers,
  FolderPlus,
  ArrowLeft,
  Download,
  Unlock,
  Trash2,
  Pencil,
  RefreshCw,
  FileText,
  FolderArchive,
  ArrowDownLeft,
  ArrowUpRight,
  Plus,
  Lock,
} from 'lucide-react';
import { api, Library, LibraryItem, VaultDocument } from '../../services/api';
import { Banner } from './common/Banner';
import { formatFileSize } from './common/FileDropzone';
import { VaultLockScreen } from './VaultLockScreen';
import { useAuth } from '../context/AuthContext';
import { isKekEnvelope, unwrapOwnerKeyWithKek } from '../../core/crypto/sharingKeyUtils';
import { parseKeyFromInput } from '../../core/crypto/keyUtils';
import { decryptAnyBlob } from '../../core/crypto/service';

interface LibrariesPanelProps {
  externalSearchQuery?: string;
  /** Narrows the list to libraries holding files exchanged with this user. */
  collaboratorFilter?: string | null;
  onClearCollaboratorFilter?: () => void;
}

function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

const avatarColors = ['#0284c7', '#2563eb', '#7c3aed', '#db2777', '#059669', '#d97706'];
function avatarBg(name: string): string {
  let hash = 0;
  for (let i = 0; i < name.length; i++) hash = name.charCodeAt(i) + ((hash << 5) - hash);
  return avatarColors[Math.abs(hash) % avatarColors.length];
}

/**
 * Libraries: folders ("projects") of documents, typically the files exchanged with one person.
 * Files are added from the vault and from Shared with me / Shared by me ("Add to library").
 */
export const LibrariesPanel: React.FC<LibrariesPanelProps> = ({ externalSearchQuery = '', collaboratorFilter = null, onClearCollaboratorFilter }) => {
  const { user, masterKek, isVaultUnlocked, sessionEpoch } = useAuth();
  const [libraries, setLibraries] = useState<Library[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const newNameId = useId();

  const load = useCallback(async () => {
    if (!user || !isVaultUnlocked) {
      setLibraries([]);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setLibraries((await api.listLibraries()).libraries);
    } catch (err) {
      if (err instanceof Error && err.message === 'Request cancelled') return;
      setError(err instanceof Error ? err.message : 'Could not load your libraries.');
    } finally {
      setLoading(false);
    }
  }, [user?.id, isVaultUnlocked]);

  useEffect(() => {
    void load();
    const onUpdate = () => void load();
    window.addEventListener('securebox:libraries-updated', onUpdate);
    window.addEventListener('securebox:shares-updated', onUpdate);
    return () => {
      window.removeEventListener('securebox:libraries-updated', onUpdate);
      window.removeEventListener('securebox:shares-updated', onUpdate);
    };
  }, [load, sessionEpoch]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    setError(null);
    try {
      const lib = await api.createLibrary(newName.trim());
      setLibraries((prev) => [lib, ...prev]);
      setNewName('');
      setCreating(false);
      setOpenId(lib.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not create the library.');
    }
  };

  if (user && !isVaultUnlocked) {
    return (
      <div className="panel-card vault-container">
        <VaultLockScreen />
      </div>
    );
  }

  if (openId) {
    return (
      <LibraryDetail
        libraryId={openId}
        searchQuery={externalSearchQuery}
        masterKek={masterKek}
        userId={user?.id ?? ''}
        onBack={() => {
          setOpenId(null);
          void load();
        }}
      />
    );
  }

  const q = externalSearchQuery.trim().toLowerCase();
  const visible = libraries.filter((l) => {
    if (collaboratorFilter && !l.collaborators.some((c) => c.toLowerCase() === collaboratorFilter.toLowerCase())) return false;
    if (!q) return true;
    return l.name.toLowerCase().includes(q) || l.collaborators.some((c) => c.toLowerCase().includes(q));
  });

  return (
    <div className="panel-card vault-container">
      <div className="library-header">
        <div>
          <h2 className="panel-title">Libraries</h2>
          <p className="panel-subtitle">
            Group the files you exchange with people into folders. Received files are copied into your vault, so they stay after the share
            expires.
          </p>
        </div>
        <div className="library-header-actions">
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()} disabled={loading} aria-label="Refresh libraries" title="Refresh">
            <RefreshCw size={14} className={loading ? 'animate-spin' : ''} aria-hidden="true" />
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => setCreating((v) => !v)}>
            <FolderPlus size={14} aria-hidden="true" />
            <span>New library</span>
          </button>
        </div>
      </div>

      {error && <Banner variant="error" title="Libraries">{error}</Banner>}

      {collaboratorFilter && (
        <div className="library-filter-bar">
          <span>
            Libraries with <strong>@{collaboratorFilter}</strong>
          </span>
          {onClearCollaboratorFilter && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={onClearCollaboratorFilter}>
              Clear filter
            </button>
          )}
        </div>
      )}

      {creating && (
        <form className="library-create" onSubmit={handleCreate}>
          <label className="sr-only" htmlFor={newNameId}>
            Library name
          </label>
          <input
            id={newNameId}
            className="form-input"
            maxLength={80}
            placeholder="Library name, e.g. Apartment lease with @sam"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            autoFocus
          />
          <button type="submit" className="btn btn-primary btn-sm" disabled={!newName.trim()}>
            Create
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => setCreating(false)}>
            Cancel
          </button>
        </form>
      )}

      {visible.length === 0 ? (
        <div className="empty-vault-state library-empty">
          <Layers size={36} aria-hidden="true" />
          {loading ? (
            <p>Loading libraries...</p>
          ) : q || collaboratorFilter ? (
            <p>No libraries match your filter.</p>
          ) : (
            <>
              <p>No libraries yet.</p>
              <p className="form-help">
                Create one here, or use <strong>Add to library</strong> on a file in your vault, Shared with me or Shared by me.
              </p>
            </>
          )}
        </div>
      ) : (
        <div className="library-grid">
          {visible.map((l) => (
            <button type="button" key={l.id} className="library-card glass-stat-card" onClick={() => setOpenId(l.id)}>
              <span className="library-card-icon" aria-hidden="true">
                <Layers size={18} />
              </span>
              <span className="library-card-name" title={l.name}>
                {l.name}
              </span>
              <span className="library-card-meta">
                {l.item_count} {l.item_count === 1 ? 'file' : 'files'} · {formatFileSize(l.total_size)}
              </span>
              <span className="library-card-foot">
                {l.collaborators.length > 0 ? (
                  <span className="library-avatars" aria-label={`With ${l.collaborators.map((c) => '@' + c).join(', ')}`}>
                    {l.collaborators.slice(0, 4).map((c) => (
                      <span key={c} className="library-avatar" style={{ background: avatarBg(c) }} title={`@${c}`}>
                        {c.slice(0, 2).toUpperCase()}
                      </span>
                    ))}
                    {l.collaborators.length > 4 && <span className="library-avatar is-more">+{l.collaborators.length - 4}</span>}
                  </span>
                ) : (
                  <span className="library-card-meta">Only you</span>
                )}
                <span className="library-card-date">Updated {new Date(l.updated_at).toLocaleDateString()}</span>
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
};

interface LibraryDetailProps {
  libraryId: string;
  searchQuery: string;
  masterKek: CryptoKey | null;
  userId: string;
  onBack: () => void;
}

const LibraryDetail: React.FC<LibraryDetailProps> = ({ libraryId, searchQuery, masterKek, userId, onBack }) => {
  const [name, setName] = useState('');
  const [items, setItems] = useState<LibraryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [renaming, setRenaming] = useState(false);
  const [draftName, setDraftName] = useState('');
  const [adding, setAdding] = useState(false);
  const [vaultDocs, setVaultDocs] = useState<VaultDocument[] | null>(null);
  const [pickDocId, setPickDocId] = useState('');
  const ids = { rename: useId(), pick: useId() };

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getLibrary(libraryId);
      setName(res.library.name);
      setItems(res.items);
    } catch (err) {
      if (err instanceof Error && err.message === 'Request cancelled') return;
      setError(err instanceof Error ? err.message : 'Could not open this library.');
    } finally {
      setLoading(false);
    }
  }, [libraryId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDecrypt = async (item: LibraryItem) => {
    setBusyId(item.id);
    setError(null);
    try {
      if (!masterKek) throw new Error('Unlock your vault to open this file.');
      const keyHex = isKekEnvelope(item.wrapped_key_owner) ? await unwrapOwnerKeyWithKek(item.wrapped_key_owner, masterKek, userId) : item.wrapped_key_owner;
      const key = await parseKeyFromInput(keyHex);
      const blob = await api.downloadDocumentBlob(item.id);
      const result = await decryptAnyBlob(blob, key);
      saveBlob(result.downloadBlob, result.downloadFilename);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decryption failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDownload = async (item: LibraryItem) => {
    setBusyId(item.id);
    try {
      saveBlob(await api.downloadDocumentBlob(item.id), `${item.name}.sbox`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRemove = async (item: LibraryItem) => {
    if (!window.confirm(`Take "${item.name}" out of ${name}? It stays in your vault.`)) return;
    setBusyId(item.id);
    try {
      await api.removeLibraryItem(libraryId, item.id);
      setItems((prev) => prev.filter((i) => i.id !== item.id));
      window.dispatchEvent(new CustomEvent('securebox:libraries-updated'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not remove the file.');
    } finally {
      setBusyId(null);
    }
  };

  const handleRename = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draftName.trim()) return;
    try {
      const res = await api.renameLibrary(libraryId, draftName.trim());
      setName(res.name);
      setRenaming(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not rename the library.');
    }
  };

  const handleDeleteLibrary = async () => {
    if (!window.confirm(`Delete the library "${name}"? Its ${items.length} file(s) stay in your vault.`)) return;
    try {
      await api.deleteLibrary(libraryId);
      window.dispatchEvent(new CustomEvent('securebox:libraries-updated'));
      onBack();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not delete the library.');
    }
  };

  const openAddFromVault = async () => {
    setAdding(true);
    setPickDocId('');
    try {
      setVaultDocs((await api.listDocuments()).documents);
    } catch (err) {
      setVaultDocs([]);
      setError(err instanceof Error ? err.message : 'Could not load your vault.');
    }
  };

  const handleAddFromVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pickDocId) return;
    try {
      await api.addLibraryItem(libraryId, { documentId: pickDocId });
      setAdding(false);
      window.dispatchEvent(new CustomEvent('securebox:libraries-updated'));
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not add the file.');
    }
  };

  const q = searchQuery.trim().toLowerCase();
  const visible = items.filter(
    (i) => !q || i.name.toLowerCase().includes(q) || (i.counterpart_username ?? '').toLowerCase().includes(q)
  );
  const inLibrary = new Set(items.map((i) => i.id));
  const pickable = (vaultDocs ?? []).filter((d) => !inLibrary.has(d.id));
  const people = Array.from(new Set(items.map((i) => i.counterpart_username).filter((u): u is string => !!u)));

  return (
    <div className="panel-card vault-container">
      <div className="library-header">
        <div className="library-detail-title">
          <button type="button" className="btn btn-secondary btn-sm" onClick={onBack} aria-label="Back to libraries">
            <ArrowLeft size={14} aria-hidden="true" />
          </button>
          {renaming ? (
            <form className="library-create" onSubmit={handleRename}>
              <label className="sr-only" htmlFor={ids.rename}>
                Library name
              </label>
              <input id={ids.rename} className="form-input" maxLength={80} value={draftName} onChange={(e) => setDraftName(e.target.value)} autoFocus />
              <button type="submit" className="btn btn-primary btn-sm" disabled={!draftName.trim()}>
                Save
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setRenaming(false)}>
                Cancel
              </button>
            </form>
          ) : (
            <div>
              <h2 className="panel-title">{name || 'Library'}</h2>
              <p className="panel-subtitle">
                {items.length} {items.length === 1 ? 'file' : 'files'}
                {people.length > 0 ? ` · with ${people.map((p) => '@' + p).join(', ')}` : ''}
              </p>
            </div>
          )}
        </div>
        {!renaming && (
          <div className="library-header-actions">
            <button type="button" className="btn btn-primary btn-sm" onClick={openAddFromVault}>
              <Plus size={14} aria-hidden="true" />
              <span>Add from vault</span>
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => {
                setDraftName(name);
                setRenaming(true);
              }}
              aria-label="Rename library"
              title="Rename"
            >
              <Pencil size={14} aria-hidden="true" />
            </button>
            <button type="button" className="btn btn-secondary btn-sm library-danger" onClick={handleDeleteLibrary} aria-label="Delete library" title="Delete library">
              <Trash2 size={14} aria-hidden="true" />
            </button>
          </div>
        )}
      </div>

      {error && <Banner variant="error" title="Library">{error}</Banner>}

      {adding && (
        <form className="library-create" onSubmit={handleAddFromVault}>
          <label className="sr-only" htmlFor={ids.pick}>
            Vault file
          </label>
          <select id={ids.pick} className="form-input" value={pickDocId} onChange={(e) => setPickDocId(e.target.value)} disabled={vaultDocs === null}>
            <option value="">{vaultDocs === null ? 'Loading vault...' : pickable.length === 0 ? 'Every vault file is already here' : 'Choose a file from your vault'}</option>
            {pickable.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name} ({formatFileSize(d.ciphertext_size)})
              </option>
            ))}
          </select>
          <button type="submit" className="btn btn-primary btn-sm" disabled={!pickDocId}>
            Add
          </button>
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => setAdding(false)}>
            Cancel
          </button>
        </form>
      )}

      {visible.length === 0 ? (
        <div className="empty-vault-state library-empty">
          <Lock size={36} aria-hidden="true" />
          {loading ? (
            <p>Loading...</p>
          ) : q ? (
            <p>No files match your search.</p>
          ) : (
            <>
              <p>This library is empty.</p>
              <p className="form-help">Add files from your vault, or use Add to library on a file in Shared with me or Shared by me.</p>
            </>
          )}
        </div>
      ) : (
        <div className="vault-table-wrapper">
          <table className="vault-table library-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>From / to</th>
                <th>Size</th>
                <th>Added</th>
                <th className="library-actions-col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((item) => (
                <tr key={item.id}>
                  <td>
                    <span className="library-file-name">
                      {item.format_version === 2 ? <FolderArchive size={16} aria-hidden="true" /> : <FileText size={16} aria-hidden="true" />}
                      <span title={item.name}>{item.name}</span>
                    </span>
                  </td>
                  <td>
                    {item.direction === 'received' && item.counterpart_username ? (
                      <span className="library-direction">
                        <ArrowDownLeft size={14} aria-hidden="true" /> from @{item.counterpart_username}
                      </span>
                    ) : item.direction === 'sent' && item.counterpart_username ? (
                      <span className="library-direction">
                        <ArrowUpRight size={14} aria-hidden="true" /> to @{item.counterpart_username}
                      </span>
                    ) : (
                      <span className="library-direction is-muted">Your file</span>
                    )}
                  </td>
                  <td>{formatFileSize(item.ciphertext_size)}</td>
                  <td>{new Date(item.added_at).toLocaleDateString()}</td>
                  <td className="library-actions-col">
                    <span className="library-row-actions">
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => handleDecrypt(item)} disabled={busyId === item.id} title="Decrypt and save">
                        <Unlock size={14} aria-hidden="true" />
                        <span>{busyId === item.id ? 'Working...' : 'Decrypt'}</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => handleDownload(item)}
                        disabled={busyId === item.id}
                        title="Download encrypted .sbox"
                        aria-label={`Download ${item.name} as .sbox`}
                      >
                        <Download size={14} aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => handleRemove(item)}
                        disabled={busyId === item.id}
                        title="Take out of this library (stays in your vault)"
                        aria-label={`Remove ${item.name} from this library`}
                      >
                        <Trash2 size={14} aria-hidden="true" />
                      </button>
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
