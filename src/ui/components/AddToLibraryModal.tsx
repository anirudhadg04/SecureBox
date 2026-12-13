import React, { useEffect, useId, useMemo, useState } from 'react';
import { Layers, FolderPlus, X, Check } from 'lucide-react';
import { api, Library, SharedDocumentItem } from '../../services/api';
import { Banner } from './common/Banner';
import { formatFileSize } from './common/FileDropzone';
import { useAuth } from '../context/AuthContext';
import { useModalA11y } from '../hooks/useModalA11y';
import { wrapOwnerKeyWithKek } from '../../core/crypto/sharingKeyUtils';
import { bytesToHex } from '../../core/crypto/keyUtils';

/** What is being filed into a library. */
export type LibraryTarget =
  | { kind: 'own'; documentId: string; name: string }
  | { kind: 'sent'; shareId: string; name: string; counterpart: string }
  | { kind: 'received'; share: SharedDocumentItem };

interface AddToLibraryModalProps {
  target: LibraryTarget;
  onClose: () => void;
  onAdded?: (libraryName: string) => void;
}

function targetName(t: LibraryTarget): string {
  return t.kind === 'received' ? t.share.document_name : t.name;
}

function targetCounterpart(t: LibraryTarget): string | null {
  if (t.kind === 'received') return t.share.sender_username;
  if (t.kind === 'sent') return t.counterpart;
  return null;
}

/**
 * Files a document into a library (an existing one or a new one). Libraries that already hold
 * files exchanged with the same person are listed first. A received file is copied into the
 * user's own storage: its key is unwrapped from the share and re-wrapped with the vault key here,
 * in the browser; the server only ever sees wrapped keys.
 */
export const AddToLibraryModal: React.FC<AddToLibraryModalProps> = ({ target, onClose, onAdded }) => {
  const { user, masterKek, unwrapShareKey } = useAuth();
  const dialogRef = useModalA11y<HTMLDivElement>(onClose);
  const ids = { title: useId(), name: useId(), remove: useId() };

  const counterpart = targetCounterpart(target);
  const [libraries, setLibraries] = useState<Library[] | null>(null);
  const [selected, setSelected] = useState<string | 'new' | null>(null);
  const [newName, setNewName] = useState(counterpart ? `Files with @${counterpart}` : '');
  const [removeShare, setRemoveShare] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .listLibraries()
      .then(({ libraries }) => {
        if (cancelled) return;
        setLibraries(libraries);
        const match = counterpart ? libraries.find((l) => l.collaborators.some((c) => c.toLowerCase() === counterpart.toLowerCase())) : undefined;
        setSelected(match ? match.id : libraries.length === 0 ? 'new' : null);
      })
      .catch((err) => {
        if (cancelled) return;
        setLibraries([]);
        setSelected('new');
        setError(err instanceof Error ? err.message : 'Could not load your libraries.');
      });
    return () => {
      cancelled = true;
    };
  }, [counterpart]);

  // Libraries shared with the same collaborator first, then the rest by recent activity.
  const ordered = useMemo(() => {
    if (!libraries) return { withPerson: [] as Library[], others: [] as Library[] };
    const isWith = (l: Library) => !!counterpart && l.collaborators.some((c) => c.toLowerCase() === counterpart.toLowerCase());
    return { withPerson: libraries.filter(isWith), others: libraries.filter((l) => !isWith(l)) };
  }, [libraries, counterpart]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || busy) return;
    if (selected === 'new' && !newName.trim()) {
      setError('Give the new library a name.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      let libraryId: string;
      let libraryName: string;
      if (selected === 'new') {
        const created = await api.createLibrary(newName.trim());
        libraryId = created.id;
        libraryName = created.name;
        setLibraries((prev) => (prev ? [created, ...prev] : [created]));
        setSelected(created.id);
      } else {
        libraryId = selected;
        libraryName = libraries?.find((l) => l.id === selected)?.name ?? 'library';
      }

      if (target.kind === 'own') {
        await api.addLibraryItem(libraryId, { documentId: target.documentId });
      } else if (target.kind === 'sent') {
        await api.addLibraryItem(libraryId, { shareId: target.shareId });
      } else {
        if (!user || !masterKek) throw new Error('Unlock your vault to save files shared with you.');
        const keyBytes = await unwrapShareKey(target.share);
        let wrappedKeyOwner: string;
        try {
          wrappedKeyOwner = await wrapOwnerKeyWithKek(bytesToHex(keyBytes), masterKek, user.id);
        } finally {
          keyBytes.fill(0);
        }
        await api.addLibraryItem(libraryId, { shareId: target.share.share_id, wrappedKeyOwner, removeShare });
      }

      setDone(libraryName);
      onAdded?.(libraryName);
      window.dispatchEvent(new CustomEvent('securebox:libraries-updated'));
      if (target.kind !== 'own') window.dispatchEvent(new CustomEvent('securebox:shares-updated'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not add the file to the library.');
    } finally {
      setBusy(false);
    }
  };

  const option = (l: Library) => (
    <label key={l.id} className={`library-option${selected === l.id ? ' is-selected' : ''}`}>
      <input type="radio" name="library" value={l.id} checked={selected === l.id} onChange={() => setSelected(l.id)} disabled={busy} />
      <span className="library-option-main">
        <span className="library-option-name">{l.name}</span>
        <span className="library-option-meta">
          {l.item_count} {l.item_count === 1 ? 'file' : 'files'}
          {l.collaborators.length > 0 ? ` · with ${l.collaborators.map((c) => `@${c}`).join(', ')}` : ''}
        </span>
      </span>
    </label>
  );

  return (
    <div className="modal-backdrop">
      <div ref={dialogRef} className="modal-card panel-card" role="dialog" aria-modal="true" aria-labelledby={ids.title}>
        <div className="library-modal-head">
          <div className="library-modal-title">
            <Layers size={20} aria-hidden="true" />
            <h3 id={ids.title}>Add to library</h3>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} aria-label="Close">
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <p className="library-modal-file" title={targetName(target)}>
          <strong>{targetName(target)}</strong>
          {counterpart ? <span> · {target.kind === 'received' ? 'from' : 'sent to'} @{counterpart}</span> : null}
        </p>

        {error && <Banner variant="error" title="Library">{error}</Banner>}

        {done ? (
          <div>
            <Banner variant="success" title="Added">
              <span>
                <strong>{targetName(target)}</strong> is now in <strong>{done}</strong>.
                {target.kind === 'received' ? ' A copy is stored in your vault, so it stays after the share expires.' : ''}
              </span>
            </Banner>
            <div className="library-modal-actions">
              <button type="button" className="btn btn-primary" onClick={onClose}>
                <Check size={16} aria-hidden="true" />
                <span>Done</span>
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSubmit}>
            {libraries === null ? (
              <p className="form-help">Loading your libraries...</p>
            ) : (
              <fieldset className="library-options" disabled={busy}>
                <legend className="sr-only">Choose a library</legend>
                {ordered.withPerson.length > 0 && (
                  <>
                    <div className="library-options-heading">With @{counterpart}</div>
                    {ordered.withPerson.map(option)}
                  </>
                )}
                {ordered.others.length > 0 && (
                  <>
                    {ordered.withPerson.length > 0 && <div className="library-options-heading">Other libraries</div>}
                    {ordered.others.map(option)}
                  </>
                )}
                <label className={`library-option${selected === 'new' ? ' is-selected' : ''}`}>
                  <input type="radio" name="library" value="new" checked={selected === 'new'} onChange={() => setSelected('new')} />
                  <span className="library-option-main">
                    <span className="library-option-name">
                      <FolderPlus size={14} aria-hidden="true" /> New library
                    </span>
                  </span>
                </label>
                {selected === 'new' && (
                  <div className="form-group library-new-name">
                    <label className="form-label" htmlFor={ids.name}>
                      Library name
                    </label>
                    <input
                      id={ids.name}
                      className="form-input"
                      maxLength={80}
                      value={newName}
                      onChange={(e) => setNewName(e.target.value)}
                      placeholder="e.g. Tax documents 2026"
                      autoFocus
                    />
                  </div>
                )}
              </fieldset>
            )}

            {target.kind === 'received' && (
              <div className="library-received-note">
                <p className="form-help">
                  A copy ({formatFileSize(target.share.ciphertext_size)}) is saved to your own storage, so it stays after the share
                  expires. The key is re-wrapped in your browser.
                </p>
                <label className="ks-confirm" htmlFor={ids.remove}>
                  <input id={ids.remove} type="checkbox" checked={removeShare} onChange={(e) => setRemoveShare(e.target.checked)} disabled={busy} />
                  <span>Remove it from Shared with me afterwards (so it isn&apos;t counted twice)</span>
                </label>
              </div>
            )}

            <div className="library-modal-actions">
              <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy || !selected}>
                <Layers size={16} aria-hidden="true" />
                <span>{busy ? 'Adding...' : 'Add to library'}</span>
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
};
