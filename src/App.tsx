import React, { useState, useEffect, useRef } from 'react';
import {
  Lock,
  Unlock,
  HardDrive,
  LogOut,
  UserPlus,
  Search,
  Share2,
  ShieldCheck,
  Users,
  X,
  Layers,
  Sparkles,
  ArrowRight,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { EncryptPanel } from './ui/components/EncryptPanel';
import { DecryptPanel } from './ui/components/DecryptPanel';
import { VaultPanel } from './ui/components/VaultPanel';
import { AuthModal } from './ui/components/AuthModal';
import { RecoveryKitModal } from './ui/components/RecoveryKitModal';
import { AuthProvider, useAuth } from './ui/context/AuthContext';
import { api, SharedDocumentItem, SharedByMeDocumentItem } from './services/api';
import { Banner } from './ui/components/common/Banner';
import { EmailConfirmationBanner, EmailConfirmationGate } from './ui/components/EmailVerification';
import { ToastViewport } from './ui/components/common/Toast';
import { SessionPill } from './ui/components/common/SessionPill';
import { PipelineCard } from './ui/components/common/PipelineCard';
import { useClock } from './ui/hooks/useClock';
import { HalftoneSphere } from './ui/components/common/HalftoneSphere';

export type NavigationSection =
  | 'encrypt'
  | 'decrypt'
  | 'vault'
  | 'shared-with-me'
  | 'shared-by-me'
  | 'libraries-coming-soon';

/** Time-of-day greeting. Owns the clock so only this text re-renders as the hour changes. */
const Greeting: React.FC<{ name?: string }> = ({ name }) => {
  const h = useClock().getHours();
  const text = h < 5 ? 'Good night' : h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening';
  return <>{name ? `${text}, ${name}` : text}</>;
};

const AppContent: React.FC = () => {
  const [activeSection, setActiveSection] = useState<NavigationSection>('encrypt');
  const [showAuthModal, setShowAuthModal] = useState<boolean>(false);
  const [authModalMode, setAuthModalMode] = useState<'login' | 'register'>('register');
  // Token from an emailed password-reset link (/#reset-token=...). Read once, then scrubbed from the URL.
  const [resetLinkToken, setResetLinkToken] = useState<string>('');

  useEffect(() => {
    const match = window.location.hash.match(/^#reset-token=([^&]+)/);
    if (!match) return;
    try {
      setResetLinkToken(decodeURIComponent(match[1]));
      setShowAuthModal(true);
    } catch {
      // Malformed link; ignore.
    }
    // Remove the token from the address bar and history so it can't be reused from there.
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
  }, []);

  // Emailed confirmation link (/#verify-email=...): confirmed here, then scrubbed from the URL.
  const [verifyNotice, setVerifyNotice] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => {
    const match = window.location.hash.match(/^#verify-email=([^&]+)/);
    if (!match) return;
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
    let token: string;
    try {
      token = decodeURIComponent(match[1]);
    } catch {
      setVerifyNotice({ ok: false, text: 'This confirmation link is invalid.' });
      return;
    }
    api.verifyEmail(token)
      .then((res) => {
        setVerifyNotice({ ok: true, text: res.message });
        void refreshUser().catch(() => {});
      })
      .catch((err) => setVerifyNotice({ ok: false, text: err instanceof Error ? err.message : 'Could not confirm your email.' }));
  }, []);

  // Contextual search state
  const [searchQuery, setSearchQuery] = useState<string>('');
  const searchInputRef = useRef<HTMLInputElement>(null);

  // Collaborator filtering state
  const [selectedCollaborator, setSelectedCollaborator] = useState<string | null>(null);

  // Real sharing lists for badges and collaborator rail
  const [sharedWithMeList, setSharedWithMeList] = useState<SharedDocumentItem[]>([]);
  const [sharedByMeList, setSharedByMeList] = useState<SharedByMeDocumentItem[]>([]);

  const {
    user,
    isLoading,
    isLoggingOut,
    logout,
    logoutNotice,
    clearLogoutNotice,
    sessionEpoch,
    refreshUser,
  } = useAuth();
  // Vault and sharing stay closed until the account's email is confirmed (the server enforces it too).
  const vaultLocked = user?.emailVerified === false;

  const userRef = useRef<typeof user>(user);
  userRef.current = user;

  // Reset transient filters and navigate away from protected views when session teardown occurs
  useEffect(() => {
    if (!user) {
      if (
        activeSection === 'vault' ||
        activeSection === 'shared-with-me' ||
        activeSection === 'shared-by-me'
      ) {
        setActiveSection('encrypt');
      }
    }
    setSearchQuery('');
    setSelectedCollaborator(null);
  }, [user, sessionEpoch]);

  // Load real sharing records when authenticated, update reactively on shares-updated event
  const loadSharingData = React.useCallback(() => {
    if (!user || user.emailVerified === false) {
      setSharedWithMeList([]);
      setSharedByMeList([]);
      setSelectedCollaborator(null);
      return;
    }
    Promise.all([
      api.listSharedWithMe().catch(() => ({ shares: [] })),
      api.listSharedByMe().catch(() => ({ shares: [] })),
    ]).then(([inbound, outbound]) => {
      if (!userRef.current) return;
      setSharedWithMeList(inbound.shares || []);
      setSharedByMeList(outbound.shares || []);
    }).catch(() => {});
  }, [user]);

  useEffect(() => {
    loadSharingData();
    window.addEventListener('securebox:shares-updated', loadSharingData);
    return () => {
      window.removeEventListener('securebox:shares-updated', loadSharingData);
    };
  }, [loadSharingData, sessionEpoch]);

  // Browser History and bfcache protection: re-validate authentication on navigation
  useEffect(() => {
    const handleHistoryNav = async (e: Event) => {
      const pageshowEvt = e as PageTransitionEvent;
      if (pageshowEvt.persisted || e.type === 'popstate') {
        try {
          const { user: serverUser } = await api.getMe();
          if (!serverUser && userRef.current) {
            await logout();
          }
        } catch {
          if (userRef.current) await logout();
        }
      }
    };

    window.addEventListener('popstate', handleHistoryNav);
    window.addEventListener('pageshow', handleHistoryNav);

    return () => {
      window.removeEventListener('popstate', handleHistoryNav);
      window.removeEventListener('pageshow', handleHistoryNav);
    };
  }, [logout]);

  const handleLogout = async () => {
    setShowAuthModal(false);
    await logout();
    setActiveSection('encrypt');
    setSearchQuery('');
    setSelectedCollaborator(null);
  };

  // Derive real collaborators with deterministic avatars
  const realCollaborators = React.useMemo(() => {
    const map = new Map<string, { username: string; count: number; role: 'sender' | 'recipient' | 'both' }>();

    for (const item of sharedWithMeList) {
      const u = item.sender_username;
      const existing = map.get(u.toLowerCase());
      if (existing) {
        existing.count += 1;
        if (existing.role === 'recipient') existing.role = 'both';
      } else {
        map.set(u.toLowerCase(), { username: u, count: 1, role: 'sender' });
      }
    }

    for (const item of sharedByMeList) {
      const u = item.recipient_username;
      const existing = map.get(u.toLowerCase());
      if (existing) {
        existing.count += 1;
        if (existing.role === 'sender') existing.role = 'both';
      } else {
        map.set(u.toLowerCase(), { username: u, count: 1, role: 'recipient' });
      }
    }

    return Array.from(map.values());
  }, [sharedWithMeList, sharedByMeList]);

  // Keyboard shortcut listener (Ctrl+K / Cmd+K to focus search, Escape to clear)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === 'Escape') {
        if (document.activeElement === searchInputRef.current) {
          if (searchQuery) {
            setSearchQuery('');
          } else {
            searchInputRef.current?.blur();
          }
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [searchQuery]);

  const handleOpenAuth = (mode: 'login' | 'register') => {
    setAuthModalMode(mode);
    setShowAuthModal(true);
  };

  const handleNavClick = (section: NavigationSection) => {
    if (section === 'vault' || section === 'shared-with-me' || section === 'shared-by-me') {
      if (!user) {
        handleOpenAuth('register');
        return;
      }
    }
    setActiveSection(section);
  };

  // Compute placeholder per section
  const searchPlaceholder = React.useMemo(() => {
    switch (activeSection) {
      case 'encrypt':
        return 'Filter selected files...';
      case 'decrypt':
        return 'Filter selected files...';
      case 'vault':
        return 'Search documents by name or format...';
      case 'shared-with-me':
        return 'Search shared files by name or sender...';
      case 'shared-by-me':
        return 'Search shared files by name or recipient...';
      case 'libraries-coming-soon':
        return 'Search unavailable';
      default:
        return 'Search...';
    }
  }, [activeSection]);

  const handleCollaboratorClick = (username: string) => {
    if (selectedCollaborator?.toLowerCase() === username.toLowerCase()) {
      setSelectedCollaborator(null);
    } else {
      setSelectedCollaborator(username);
      if (activeSection !== 'shared-with-me' && activeSection !== 'shared-by-me' && activeSection !== 'vault') {
        setActiveSection('shared-with-me');
      }
    }
  };

  // Helper for deterministic avatar color from string
  const getAvatarBg = (name: string) => {
    const colors = ['#0284c7', '#2563eb', '#7c3aed', '#db2777', '#059669', '#d97706'];
    let hash = 0;
    for (let i = 0; i < name.length; i++) {
      hash = name.charCodeAt(i) + ((hash << 5) - hash);
    }
    return colors[Math.abs(hash) % colors.length];
  };

  const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

  const renderSplash = (title: string, subtitle: string) => (
    <div className="app-viewport">
      <div className="glass-window" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <div className="panel-card splash-card" role="status" aria-live="polite">
          <div className="splash-spinner" aria-hidden="true" />
          <div style={{ fontSize: '1.1rem', fontWeight: 600, color: 'var(--sb-text)', marginBottom: '6px' }}>{title}</div>
          <p style={{ fontSize: '0.875rem', color: 'var(--sb-text-muted)' }}>{subtitle}</p>
        </div>
      </div>
    </div>
  );

  // Render neutral loading/teardown screens to enforce rendering boundaries
  if (isLoading) {
    return renderSplash('Initializing SecureBox...', 'Validating secure cryptographic sandbox');
  }

  if (isLoggingOut) {
    return renderSplash('Signing out securely...', 'Purging transient cryptographic keys and memory');
  }

  const navItem = (
    section: NavigationSection,
    Icon: LucideIcon,
    label: string,
    trailing?: React.ReactNode
  ) => (
    <button
      type="button"
      className={`sidebar-nav-item ${activeSection === section ? 'active' : ''}`}
      onClick={() => handleNavClick(section)}
      aria-current={activeSection === section ? 'page' : undefined}
    >
      <span className="nav-label">
        <Icon size={19} aria-hidden={true} />
        <span>{label}</span>
      </span>
      {trailing}
    </button>
  );

  // Hero call to action: open the active panel's file picker (inside the click, so browsers allow it)
  const openFilePicker = (section: NavigationSection) => {
    const panel = document.getElementById(`panel-${section}`);
    const input = panel?.querySelector<HTMLInputElement>('input[type="file"]');
    if (input) input.click();
    else panel?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const showHero = activeSection === 'encrypt' || activeSection === 'decrypt';

  return (
    <div className="app-viewport">
      <div className="glass-window">
        {/* Floating sidebar */}
        <aside className="glass-sidebar" aria-label="Main Navigation">
          <div className="sidebar-logo">
            <div className="logo-graphic" aria-hidden="true">
              <ShieldCheck size={26} strokeWidth={2} />
            </div>
            <div>
              <div className="sidebar-brand-name">SecureBox</div>
              <div className="sidebar-brand-tag">Client-side encryption</div>
            </div>
          </div>

          <nav aria-label="Sections" style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
            <div>
              <div className="sidebar-section-title">Workspace</div>
              <div className="sidebar-nav-list">
                {navItem('encrypt', Lock, 'Encrypt')}
                {navItem('decrypt', Unlock, 'Decrypt')}
              </div>
            </div>

            <div>
              <div className="sidebar-section-title">Documents</div>
              <div className="sidebar-nav-list">
                {navItem('vault', HardDrive, 'Document Vault', !user ? <span className="nav-chip">Locked</span> : undefined)}
                {navItem('libraries-coming-soon', Layers, 'Libraries', <span className="nav-chip">Soon</span>)}
              </div>
            </div>

            {user && (
              <div>
                <div className="sidebar-section-title">Collaboration</div>
                <div className="sidebar-nav-list">
                  {navItem(
                    'shared-with-me',
                    Share2,
                    'Shared with me',
                    sharedWithMeList.length > 0 ? <span className="sidebar-badge">{sharedWithMeList.length}</span> : undefined
                  )}
                  {navItem(
                    'shared-by-me',
                    Users,
                    'Shared by me',
                    sharedByMeList.length > 0 ? <span className="nav-chip is-accent">{sharedByMeList.length}</span> : undefined
                  )}
                </div>
              </div>
            )}

            {/* Collaborators: only shown when real sharing relationships exist */}
            {user && realCollaborators.length > 0 && (
              <div>
                <div className="sidebar-section-title">Collaborators</div>
                <div className="collab-row">
                  {realCollaborators.slice(0, 8).map((collab) => {
                    const isSelected = selectedCollaborator?.toLowerCase() === collab.username.toLowerCase();
                    return (
                      <button
                        type="button"
                        key={collab.username}
                        className={`rail-collaborator-dot ${isSelected ? 'is-selected' : ''}`}
                        style={{ background: getAvatarBg(collab.username) }}
                        onClick={() => handleCollaboratorClick(collab.username)}
                        title={`@${collab.username} (${collab.count} document${collab.count > 1 ? 's' : ''}) • Click to filter`}
                        aria-label={`Filter by collaborator ${collab.username}`}
                        aria-pressed={isSelected}
                      >
                        {collab.username.slice(0, 2).toUpperCase()}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </nav>

          <div className="sidebar-footer">
            {user ? (
              <div className="session-card">
                <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                  <div className="session-avatar" aria-hidden="true">
                    {user.username.slice(0, 2).toUpperCase()}
                  </div>
                  <div style={{ overflow: 'hidden', flex: 1, minWidth: 0 }}>
                    <div
                      style={{
                        fontSize: '0.875rem',
                        fontWeight: 600,
                        color: 'var(--sb-text)',
                        textOverflow: 'ellipsis',
                        overflow: 'hidden',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {user.username}
                    </div>
                    <div
                      style={{
                        fontSize: '0.75rem',
                        color: 'var(--sb-text-muted)',
                        textOverflow: 'ellipsis',
                        overflow: 'hidden',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {user.email}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="ks-icon-btn"
                    onClick={handleLogout}
                    title="Log Out"
                    aria-label="Log Out"
                  >
                    <LogOut size={15} aria-hidden="true" />
                  </button>
                </div>
              </div>
            ) : (
              <div className="guest-cta">
                <span className="guest-cta-icon" aria-hidden="true">
                  <Sparkles size={18} />
                </span>
                <div className="guest-cta-title">Unlock your vault</div>
                <p className="guest-cta-text">Store encrypted files and share them with end-to-end keys.</p>
                <button type="button" className="btn btn-primary btn-sm guest-cta-btn" onClick={() => handleOpenAuth('register')}>
                  <UserPlus size={14} aria-hidden="true" />
                  <span>Create account</span>
                  <ArrowRight size={14} aria-hidden="true" />
                </button>
                <button type="button" className="guest-cta-link" onClick={() => handleOpenAuth('login')}>
                  Already have one? <strong>Sign in</strong>
                </button>
              </div>
            )}

            <div className="privacy-status">
              <span className="status-dot" aria-hidden="true" />
              <span>
                On-device crypto
                <br />
                Zero-knowledge server
              </span>
            </div>
          </div>
        </aside>

        {/* Main column: floating widgets */}
        <main className="glass-main" role="main">
          <div className="main-topbar">
            <div className="search-pill-box" style={{ flex: '1', maxWidth: '680px' }}>
              <Search size={18} aria-hidden="true" />
              <input
                ref={searchInputRef}
                type="text"
                placeholder={searchPlaceholder}
                className="search-pill-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                aria-label="Contextual search"
                aria-keyshortcuts={isMac ? 'Meta+K' : 'Control+K'}
              />
              {searchQuery ? (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  style={{
                    background: 'none',
                    border: 'none',
                    padding: 0,
                    cursor: 'pointer',
                    color: 'var(--sb-text-muted)',
                    display: 'flex',
                    alignItems: 'center',
                  }}
                  title="Clear search"
                  aria-label="Clear search"
                >
                  <X size={16} />
                </button>
              ) : (
                <span className="kbd-group" aria-hidden="true">
                  <kbd className="kbd">{isMac ? '⌘' : 'Ctrl'}</kbd>
                  <kbd className="kbd">K</kbd>
                </span>
              )}
            </div>

            <div className="topbar-actions">
              <SessionPill signedIn={Boolean(user)} />
            </div>
          </div>

          {showHero && (
            <section className="hero-stage" aria-labelledby="hero-title">
              <div className="hero-sky" aria-hidden="true">
                <HalftoneSphere className="hero-sphere" />
                <svg className="hero-orbit" viewBox="0 0 1000 400" preserveAspectRatio="none">
                  <ellipse cx="500" cy="200" rx="470" ry="120" />
                  <circle className="hero-orbit-node" cx="925" cy="248" r="4" />
                </svg>
              </div>

              <div className="hero-copy">
                <h1 id="hero-title" className="hero-title">
                  <Greeting name={user?.username} />
                </h1>
                <p className="hero-role">
                  {activeSection === 'encrypt' ? 'Encrypt · on this device' : 'Decrypt · on this device'}
                </p>
                <p className="hero-sub">
                  {activeSection === 'encrypt'
                    ? 'Seal any file with AES-256-GCM before it leaves this browser. The server only ever stores ciphertext.'
                    : 'Open a .sbox container with its key. Integrity is verified and the original bytes are restored locally.'}
                </p>
                <div className="hero-actions">
                  <button type="button" className="btn btn-primary hero-btn" onClick={() => openFilePicker(activeSection)}>
                    <span>{activeSection === 'encrypt' ? 'Choose files' : 'Choose .sbox file'}</span>
                    {activeSection === 'encrypt' ? <Lock size={16} aria-hidden="true" /> : <Unlock size={16} aria-hidden="true" />}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary hero-btn"
                    onClick={() => setActiveSection(activeSection === 'encrypt' ? 'decrypt' : 'encrypt')}
                  >
                    {activeSection === 'encrypt' ? 'Decrypt a file' : 'Encrypt files'}
                  </button>
                </div>
                <p className="hero-status">
                  <span className="hero-status-dot" aria-hidden="true" />
                  {user
                    ? `Keys stay on this device · ${sharedWithMeList.length} received · ${sharedByMeList.length} sent`
                    : 'Keys stay on this device · guest mode'}
                </p>
              </div>
            </section>
          )}

          {/* Active View Display */}
          <section id={`panel-${activeSection}`} role="region" aria-label="Active section">
            {logoutNotice && (
              <div style={{ marginBottom: '16px' }}>
                <Banner variant="warning" title="Session Notice">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                    <span>{logoutNotice}</span>
                    <button
                      type="button"
                      onClick={clearLogoutNotice}
                      style={{
                        background: 'none',
                        border: 'none',
                        cursor: 'pointer',
                        color: 'inherit',
                        fontWeight: 600,
                        padding: '2px 8px',
                      }}
                    >
                      Dismiss
                    </button>
                  </div>
                </Banner>
              </div>
            )}

            {verifyNotice && (
              <div className="email-confirm-banner">
                <Banner variant={verifyNotice.ok ? 'success' : 'error'} title={verifyNotice.ok ? 'Email confirmed' : 'Confirmation failed'}>
                  <span>{verifyNotice.text}</span>{' '}
                  <button type="button" className="link-btn" onClick={() => setVerifyNotice(null)}>Dismiss</button>
                </Banner>
              </div>
            )}

            <EmailConfirmationBanner />

            {vaultLocked && (activeSection === 'vault' || activeSection === 'shared-with-me' || activeSection === 'shared-by-me') && (
              <EmailConfirmationGate />
            )}

            {activeSection === 'encrypt' && (
              <EncryptPanel
                key={`encrypt-${sessionEpoch}-${user?.id || 'guest'}`}
                onRequireRegister={() => handleOpenAuth('register')}
                searchFilter={searchQuery}
              />
            )}

            {activeSection === 'decrypt' && (
              <DecryptPanel
                key={`decrypt-${sessionEpoch}-${user?.id || 'guest'}`}
                searchFilter={searchQuery}
              />
            )}

            {activeSection === 'vault' && user && !vaultLocked && (
              <VaultPanel
                key={`vault-${sessionEpoch}-${user.id}`}
                externalSearchQuery={searchQuery}
                collaboratorFilter={selectedCollaborator}
                onClearCollaboratorFilter={() => setSelectedCollaborator(null)}
                vaultTab="mine"
                onVaultTabChange={(tab) => {
                  if (tab === 'shared-with-me') setActiveSection('shared-with-me');
                  else if (tab === 'shared-by-me') setActiveSection('shared-by-me');
                  else setActiveSection('vault');
                }}
              />
            )}

            {activeSection === 'shared-with-me' && user && !vaultLocked && (
              <VaultPanel
                key={`shared-with-${sessionEpoch}-${user.id}`}
                externalSearchQuery={searchQuery}
                collaboratorFilter={selectedCollaborator}
                onClearCollaboratorFilter={() => setSelectedCollaborator(null)}
                vaultTab="shared-with-me"
                onVaultTabChange={(tab) => {
                  if (tab === 'mine') setActiveSection('vault');
                  else if (tab === 'shared-by-me') setActiveSection('shared-by-me');
                }}
              />
            )}

            {activeSection === 'shared-by-me' && user && !vaultLocked && (
              <VaultPanel
                key={`shared-by-${sessionEpoch}-${user.id}`}
                externalSearchQuery={searchQuery}
                collaboratorFilter={selectedCollaborator}
                onClearCollaboratorFilter={() => setSelectedCollaborator(null)}
                vaultTab="shared-by-me"
                onVaultTabChange={(tab) => {
                  if (tab === 'mine') setActiveSection('vault');
                  else if (tab === 'shared-with-me') setActiveSection('shared-with-me');
                }}
              />
            )}

            {activeSection === 'libraries-coming-soon' && (
              <div className="panel-card" style={{ textAlign: 'center', padding: '60px 24px' }}>
                <Layers size={48} color="var(--sb-primary)" style={{ margin: '0 auto 16px', opacity: 0.8 }} />
                <h2 className="panel-title" style={{ fontSize: '1.25rem' }}>
                  Document Collections &amp; Libraries
                </h2>
                <p className="panel-subtitle" style={{ maxWidth: '480px', margin: '8px auto 20px' }}>
                  Libraries provide client-side folder collections and tagged classification for private vault items.
                  This feature is currently in design and will be available in an upcoming update.
                </p>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setActiveSection('vault')}
                >
                  Return to Document Vault
                </button>
              </div>
            )}
          </section>

          {(activeSection === 'encrypt' || activeSection === 'decrypt') && (
            <PipelineCard mode={activeSection} />
          )}

          <footer className="app-footer-pill">
            <ShieldCheck size={16} aria-hidden="true" />
            <span>
              <strong>Security guarantee:</strong> AES-256-GCM encryption and SHA-256 integrity checks run in your browser. Keys and plaintext never leave it.
            </span>
          </footer>
        </main>
      </div>

      <RecoveryKitModal />
      <ToastViewport />

      {/* Auth Modal */}
      {showAuthModal && (
        <div className="modal-backdrop" onClick={() => { setShowAuthModal(false); setResetLinkToken(""); }}>
          <div onClick={(e) => e.stopPropagation()} style={{ width: '100%', maxWidth: '440px' }}>
            <AuthModal
              initialMode={authModalMode}
              initialResetToken={resetLinkToken}
              onClose={() => {
                setShowAuthModal(false);
                setResetLinkToken('');
              }}
            />
          </div>
        </div>
      )}
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
};

export default App;

