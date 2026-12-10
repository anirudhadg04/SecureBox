import React, { createContext, useContext, useEffect, useState } from 'react';
import { api, User } from '../../services/api';
import {
  generateSharingKeyPair,
  exportKeyToJwk,
  importPrivateJwk,
  deriveMasterKek,
  deriveMasterKekBytes,
  importMasterKekBytes,
  wrapPrivateJwkWithKek,
  unwrapPrivateJwkWithKek,
  unwrapOwnerKeyWithKek,
  wrapOwnerKeyWithKek,
  unwrapKeyAsRecipient,
  wrapKeyForRecipient,
  isKekEnvelope,
} from '../../core/crypto/sharingKeyUtils';
import {
  formatRecoveryCode,
  generateRecoverySecret,
  openKekWithRecovery,
  sealKekForRecovery,
  splitRecoverySecret,
} from '../../core/recovery/recoveryKit';
import { clearVaultKek, loadVaultKek, saveVaultKek, touchVaultKek, VAULT_IDLE_TIMEOUT_MS } from './vaultSessionStore';

export type AuthState = 'loading' | 'authenticated' | 'unauthenticated';

export interface LogoutResult {
  success: boolean;
  serverInvalidated: boolean;
  error?: string;
}

export type RecoveryKitOptions = { mode: 'code' } | { mode: 'shamir'; threshold: number; shareCount: number };

/** What the user must write down. Shown once; the server never sees it. */
export type RecoveryKitOutput = { mode: 'code'; code: string } | { mode: 'shamir'; threshold: number; shares: string[] };

/** Why the vault is locked while signed in: 'password_mismatch' means stored keys predate a password reset. */
export type VaultLockReason = 'not_unlocked' | 'password_mismatch' | null;

/**
 * Thrown by unlockVault. `wrong_password`: not the account password. `password_mismatch`: it is the
 * account password, but the vault is still sealed under an older one (after an email reset).
 */
export class VaultUnlockError extends Error {
  constructor(public readonly code: 'wrong_password' | 'password_mismatch', message: string) {
    super(message);
    this.name = 'VaultUnlockError';
  }
}

interface AuthContextType {
  user: User | null;
  authState: AuthState;
  isLoading: boolean;
  isLoggingOut: boolean;
  sessionEpoch: number;
  logoutNotice: string | null;
  clearLogoutNotice: () => void;
  login: (identifier: string, password: string) => Promise<void>;
  register: (username: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<LogoutResult>;
  teardownSession: (notice?: string | null) => void;
  sharingPrivateKey: CryptoKey | null;
  sharingKeyVersion: number | null;
  masterKek: CryptoKey | null;
  isVaultUnlocked: boolean;
  vaultLockReason: VaultLockReason;
  unlockVault: (password: string) => Promise<void>;
  /** Forgets the vault keys in this tab and the session store; the user stays signed in. */
  lockVault: () => void;
  /** A recovery kit the user has not yet confirmed saving (issued at sign-up or after recovery). */
  pendingRecoveryKit: RecoveryKitOutput | null;
  dismissPendingRecoveryKit: () => void;
  ensureSharingKeypair: () => Promise<CryptoKey | null>;
  /** Private key matching the key version a share was wrapped to (current or retired). */
  getSharingPrivateKeyForVersion: (keyVersion: number) => Promise<CryptoKey>;
  /** Unwraps a share's document key with whichever of our key versions it targets. */
  unwrapShareKey: (share: { document_id: string; wrapped_key_recipient: string; ephemeralPublicKeyJwk: JsonWebKey; recipient_key_version?: number }) => Promise<Uint8Array>;
  rotateSharingKeypair: () => Promise<{ keyVersion: number; rewrappedShares: number; skippedShares: number }>;
  createRecoveryKit: (password: string, options: RecoveryKitOptions) => Promise<RecoveryKitOutput>;
  recoverVault: (currentPassword: string, recoverySecret: Uint8Array) => Promise<{ documents: number; newKit: RecoveryKitOutput | null }>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const shareContextInfo = (documentId: string, recipientId: string) => `doc:${documentId}:recipient:${recipientId}:v1`;

async function buildRecoveryKit(
  kekBytes: Uint8Array,
  userId: string,
  options: RecoveryKitOptions
): Promise<{ record: { wrappedKek: string; kind: 'code' | 'shamir'; threshold?: number; shareCount?: number }; output: RecoveryKitOutput }> {
  const secret = generateRecoverySecret();
  try {
    const wrappedKek = await sealKekForRecovery(kekBytes, secret, userId);
    if (options.mode === 'code') {
      return { record: { wrappedKek, kind: 'code' }, output: { mode: 'code', code: await formatRecoveryCode(secret) } };
    }
    const shares = await splitRecoverySecret(secret, options.shareCount, options.threshold);
    return {
      record: { wrappedKek, kind: 'shamir', threshold: options.threshold, shareCount: options.shareCount },
      output: { mode: 'shamir', threshold: options.threshold, shares },
    };
  } finally {
    secret.fill(0);
  }
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [authState, setAuthState] = useState<AuthState>('loading');
  const [isLoggingOut, setIsLoggingOut] = useState<boolean>(false);
  const [sessionEpoch, setSessionEpoch] = useState<number>(0);
  const [logoutNotice, setLogoutNotice] = useState<string | null>(null);
  const [sharingPrivateKey, setSharingPrivateKey] = useState<CryptoKey | null>(null);
  const [sharingKeyVersion, setSharingKeyVersion] = useState<number | null>(null);
  const [masterKek, setMasterKek] = useState<CryptoKey | null>(null);
  const [vaultLockReason, setVaultLockReason] = useState<VaultLockReason>(null);
  const [pendingRecoveryKit, setPendingRecoveryKit] = useState<RecoveryKitOutput | null>(null);

  const userRef = React.useRef<User | null>(null);
  userRef.current = user;

  const masterKekRef = React.useRef<CryptoKey | null>(null);
  masterKekRef.current = masterKek;

  const sharingKeyRef = React.useRef<{ key: CryptoKey; version: number } | null>(null);
  /** Retired private keys unwrapped this session, by key_version. Cleared on teardown. */
  const retiredKeysRef = React.useRef<Map<number, CryptoKey>>(new Map());

  const authOpIdRef = React.useRef<number>(0);

  const setCurrentSharingKey = (key: CryptoKey | null, version: number | null) => {
    sharingKeyRef.current = key && version !== null ? { key, version } : null;
    setSharingPrivateKey(key);
    setSharingKeyVersion(version);
  };

  const teardownSession = (notice?: string | null) => {
    setUser(null);
    setAuthState('unauthenticated');
    setCurrentSharingKey(null, null);
    retiredKeysRef.current = new Map();
    setMasterKek(null);
    setVaultLockReason(null);
    setPendingRecoveryKit(null);
    void clearVaultKek();
    setSessionEpoch((prev) => prev + 1);
    api.setCsrfToken(null);
    api.cancelPendingRequests();
    if (notice !== undefined) {
      setLogoutNotice(notice);
    }
  };

  const ensureSharingKeypair = async (explicitKek?: CryptoKey, explicitUserId?: string): Promise<CryptoKey | null> => {
    const kek = explicitKek ?? masterKekRef.current;
    const uid = explicitUserId ?? userRef.current?.id;
    if (!kek || !uid) {
      return null;
    }

    try {
      const existing = await api.getMyKeypair();
      if (existing) {
        let privateJwk: JsonWebKey;
        if (isKekEnvelope(existing.encryptedPrivateKey)) {
          privateJwk = await unwrapPrivateJwkWithKek(existing.encryptedPrivateKey, kek, uid);
        } else {
          // Migrate legacy unencrypted JWK to KEK-wrapped envelope
          privateJwk = JSON.parse(existing.encryptedPrivateKey) as JsonWebKey;
          const wrapped = await wrapPrivateJwkWithKek(privateJwk, kek, uid);
          await api.saveSharingKeypair({ publicKeyJwk: existing.publicKeyJwk, encryptedPrivateKey: wrapped });
        }
        const privKey = await importPrivateJwk(privateJwk);
        setCurrentSharingKey(privKey, existing.keyVersion ?? 1);
        return privKey;
      }

      // No keypair yet: generate one and encrypt the private key client-side before upload
      const pair = await generateSharingKeyPair();
      const publicJwk = await exportKeyToJwk(pair.publicKey);
      const privateJwk = await exportKeyToJwk(pair.privateKey);
      const encryptedPrivateKey = await wrapPrivateJwkWithKek(privateJwk, kek, uid);
      await api.saveSharingKeypair({ publicKeyJwk: publicJwk, encryptedPrivateKey });
      setCurrentSharingKey(pair.privateKey, 1);
      return pair.privateKey;
    } catch {
      return null;
    }
  };

  /** Only treats the vault as unlocked if `kek` opens our keys; remembers it for this browser session. */
  const unlockWithKek = async (kek: CryptoKey, uid: string): Promise<boolean> => {
    const privKey = await ensureSharingKeypair(kek, uid);
    if (!privKey) return false;
    setMasterKek(kek);
    setVaultLockReason(null);
    await saveVaultKek(uid, kek);
    return true;
  };

  const unlockWith = async (password: string, uid: string): Promise<boolean> =>
    unlockWithKek(await deriveMasterKek(password, uid), uid);

  const unlockVault = async (password: string): Promise<void> => {
    const currentUser = userRef.current;
    if (!currentUser) {
      throw new Error('You must be signed in to unlock your vault.');
    }
    if (await unlockWith(password, currentUser.id)) return;
    // Tell a typo apart from a vault still sealed under a pre-reset password.
    const isAccountPassword = await api.verifyPassword(password).catch(() => false);
    if (isAccountPassword) {
      setVaultLockReason('password_mismatch');
      throw new VaultUnlockError('password_mismatch', 'Your vault is still protected by your previous password.');
    }
    throw new VaultUnlockError('wrong_password', 'Incorrect password.');
  };

  const lockVault = () => {
    if (!userRef.current) return;
    setCurrentSharingKey(null, null);
    retiredKeysRef.current = new Map();
    setMasterKek(null);
    setVaultLockReason('not_unlocked');
    void clearVaultKek();
  };

  const requireUnlocked = (): { kek: CryptoKey; uid: string } => {
    const kek = masterKekRef.current;
    const uid = userRef.current?.id;
    if (!kek || !uid) throw new Error('Unlock your vault first.');
    return { kek, uid };
  };

  const getSharingPrivateKeyForVersion = async (keyVersion: number): Promise<CryptoKey> => {
    const current = sharingKeyRef.current;
    if (current && current.version === keyVersion) return current.key;
    const cached = retiredKeysRef.current.get(keyVersion);
    if (cached) return cached;

    const { kek, uid } = requireUnlocked();
    if (!current) {
      const loaded = await ensureSharingKeypair(kek, uid);
      if (loaded && sharingKeyRef.current?.version === keyVersion) return loaded;
    }
    const { keys } = await api.getKeypairHistory();
    const retired = keys.find((k) => k.keyVersion === keyVersion);
    if (!retired) throw new Error(`Sharing key version ${keyVersion} is not available for this account.`);
    const key = await importPrivateJwk(await unwrapPrivateJwkWithKek(retired.encryptedPrivateKey, kek, uid));
    retiredKeysRef.current.set(keyVersion, key);
    return key;
  };

  const unwrapShareKey: AuthContextType['unwrapShareKey'] = async (share) => {
    const uid = userRef.current?.id;
    if (!uid) throw new Error('You must be signed in.');
    const version = share.recipient_key_version ?? sharingKeyRef.current?.version ?? 1;
    const privKey = await getSharingPrivateKeyForVersion(version);
    return unwrapKeyAsRecipient(share.wrapped_key_recipient, share.ephemeralPublicKeyJwk, privKey, shareContextInfo(share.document_id, uid));
  };

  const rotateSharingKeypair: AuthContextType['rotateSharingKeypair'] = async () => {
    const { kek, uid } = requireUnlocked();
    const current = await api.getMyKeypair();
    if (!current) throw new Error('No sharing keypair exists yet.');
    const currentVersion = current.keyVersion ?? 1;
    const currentPriv = await importPrivateJwk(await unwrapPrivateJwkWithKek(current.encryptedPrivateKey, kek, uid));

    const next = await generateSharingKeyPair();
    const nextPublicJwk = await exportKeyToJwk(next.publicKey);
    const nextEncryptedPrivate = await wrapPrivateJwkWithKek(await exportKeyToJwk(next.privateKey), kek, uid);

    // Re-wrap every active incoming share to the new public key, so the old key can be retired.
    const { shares } = await api.listSharedWithMe();
    const rewrappedShares: Array<{ shareId: string; wrappedKeyRecipient: string; ephemeralPublicKeyJwk: JsonWebKey }> = [];
    let skippedShares = 0;
    for (const share of shares) {
      const version = share.recipient_key_version ?? currentVersion;
      try {
        const oldPriv = version === currentVersion ? currentPriv : await getSharingPrivateKeyForVersion(version);
        const ctx = shareContextInfo(share.document_id, uid);
        const docKey = await unwrapKeyAsRecipient(share.wrapped_key_recipient, share.ephemeralPublicKeyJwk, oldPriv, ctx);
        const rewrapped = await wrapKeyForRecipient(docKey, nextPublicJwk, ctx);
        docKey.fill(0);
        rewrappedShares.push({ shareId: share.share_id, wrappedKeyRecipient: rewrapped.wrappedKeyBase64, ephemeralPublicKeyJwk: rewrapped.ephemeralPublicKeyJwk });
      } catch {
        // Left on its old key version; still openable through key history.
        skippedShares++;
      }
    }

    const result = await api.rotateSharingKeypair({
      publicKeyJwk: nextPublicJwk,
      encryptedPrivateKey: nextEncryptedPrivate,
      expectedKeyVersion: currentVersion,
      rewrappedShares,
    });
    retiredKeysRef.current.set(currentVersion, currentPriv);
    setCurrentSharingKey(next.privateKey, result.keyVersion);
    return { keyVersion: result.keyVersion, rewrappedShares: result.rewrappedShares, skippedShares };
  };

  const createRecoveryKit: AuthContextType['createRecoveryKit'] = async (password, options) => {
    const { uid } = requireUnlocked();
    if (!(await api.verifyPassword(password))) throw new Error('Incorrect password.');
    const kekBytes = await deriveMasterKekBytes(password, uid);
    try {
      // The password must reproduce the KEK that actually wraps our keys, or the kit would be useless.
      const existing = await api.getMyKeypair();
      if (existing) {
        await unwrapPrivateJwkWithKek(existing.encryptedPrivateKey, await importMasterKekBytes(kekBytes), uid).catch(() => {
          throw new Error('This password does not match the key that protects your vault. Recover your vault first.');
        });
      }
      const { record, output } = await buildRecoveryKit(kekBytes, uid, options);
      await api.saveRecoveryKit(record);
      return output;
    } finally {
      kekBytes.fill(0);
    }
  };

  const recoverVault: AuthContextType['recoverVault'] = async (currentPassword, recoverySecret) => {
    const uid = userRef.current?.id;
    if (!uid) throw new Error('You must be signed in to recover your vault.');
    // Verify first: re-keying under a mistyped password would lock the vault for good.
    if (!(await api.verifyPassword(currentPassword))) throw new Error('Incorrect account password.');

    const kit = await api.getRecoveryKit();
    if (!kit) throw new Error('No recovery kit exists for this account.');
    const oldKekBytes = await openKekWithRecovery(kit.wrappedKek, recoverySecret, uid);
    const newKekBytes = await deriveMasterKekBytes(currentPassword, uid);
    try {
      const oldKek = await importMasterKekBytes(oldKekBytes);
      const newKek = await importMasterKekBytes(newKekBytes);

      // Items created after the reset may already be under the new KEK; keep those as they are.
      const rewrap = async <T,>(open: (k: CryptoKey) => Promise<T>, seal: (v: T) => Promise<string>, original: string, label: string): Promise<string> => {
        try {
          return await seal(await open(oldKek));
        } catch {
          try {
            await open(newKek);
            return original;
          } catch {
            throw new Error(`Could not open ${label} with the recovered key. Nothing was changed.`);
          }
        }
      };

      const keypair = await api.getMyKeypair();
      const encryptedPrivateKey = keypair
        ? await rewrap(
            (k) => unwrapPrivateJwkWithKek(keypair.encryptedPrivateKey, k, uid),
            (jwk) => wrapPrivateJwkWithKek(jwk, newKek, uid),
            keypair.encryptedPrivateKey,
            'your sharing key'
          )
        : null;

      const { keys: retired } = keypair ? await api.getKeypairHistory() : { keys: [] };
      const history = [];
      for (const r of retired) {
        history.push({
          keyVersion: r.keyVersion,
          encryptedPrivateKey: await rewrap(
            (k) => unwrapPrivateJwkWithKek(r.encryptedPrivateKey, k, uid),
            (jwk) => wrapPrivateJwkWithKek(jwk, newKek, uid),
            r.encryptedPrivateKey,
            `retired sharing key v${r.keyVersion}`
          ),
        });
      }

      const { documents: docs } = await api.listDocuments();
      const documents = [];
      for (const d of docs) {
        documents.push({
          id: d.id,
          wrappedKeyOwner: await rewrap(
            (k) => unwrapOwnerKeyWithKek(d.wrapped_key_owner, k, uid),
            (hex) => wrapOwnerKeyWithKek(hex, newKek, uid),
            d.wrapped_key_owner,
            `"${d.name}"`
          ),
        });
      }

      // The old kit seals the old KEK, so issue a replacement of the same shape in the same swap.
      const options: RecoveryKitOptions =
        kit.kind === 'shamir' && kit.threshold && kit.shareCount
          ? { mode: 'shamir', threshold: kit.threshold, shareCount: kit.shareCount }
          : { mode: 'code' };
      const { record, output } = await buildRecoveryKit(newKekBytes, uid, options);

      await api.rekeyVault({ encryptedPrivateKey, history, documents, recoveryKit: record });

      retiredKeysRef.current = new Map();
      await unlockWith(currentPassword, uid);
      // Old codes are now void; make sure the replacement is shown wherever recovery was started.
      setPendingRecoveryKit(output);
      return { documents: documents.length, newKit: output };
    } finally {
      oldKekBytes.fill(0);
      newKekBytes.fill(0);
    }
  };

  useEffect(() => {
    // Listen for unauthorized 401s from expired sessions only when a user was authenticated
    api.onUnauthorized(() => {
      if (userRef.current) {
        teardownSession('Your session has expired. You have been signed out.');
      }
    });

    async function checkAuth() {
      const opId = ++authOpIdRef.current;
      try {
        const { user: currentUser } = await api.getMe();
        if (opId !== authOpIdRef.current) return; // Discard stale response
        if (currentUser) {
          // Reuse this browser session's vault key if it is still valid and still opens our keys.
          const storedKek = await loadVaultKek(currentUser.id);
          if (opId !== authOpIdRef.current) return;
          setUser(currentUser);
          userRef.current = currentUser;
          setVaultLockReason('not_unlocked');
          if (storedKek && !(await unlockWithKek(storedKek, currentUser.id))) {
            void clearVaultKek();
          }
          if (opId !== authOpIdRef.current) return;
          setAuthState('authenticated');
        } else {
          setUser(null);
          setAuthState('unauthenticated');
        }
      } catch {
        if (opId !== authOpIdRef.current) return;
        setUser(null);
        setAuthState('unauthenticated');
      }
    }
    checkAuth();
  }, []);

  const login = async (identifier: string, password: string) => {
    const opId = ++authOpIdRef.current;

    // If an account was previously logged in, tear down previous account state first
    if (userRef.current) {
      teardownSession(null);
    }

    const res = await api.login(identifier, password);
    if (opId !== authOpIdRef.current) return; // Stale request, discard

    setUser(res.user);
    userRef.current = res.user;
    setAuthState('authenticated');
    setSessionEpoch((prev) => prev + 1);
    if (!(await unlockWith(password, res.user.id))) {
      // The account password is right (the server just accepted it), so the vault predates a reset.
      setVaultLockReason('password_mismatch');
    }
  };

  const register = async (username: string, email: string, password: string) => {
    const opId = ++authOpIdRef.current;

    if (userRef.current) {
      teardownSession(null);
    }

    const res = await api.register(username, email, password);
    if (opId !== authOpIdRef.current) return;

    setUser(res.user);
    userRef.current = res.user;
    setAuthState('authenticated');
    setSessionEpoch((prev) => prev + 1);
    if (!(await unlockWith(password, res.user.id))) {
      setVaultLockReason('not_unlocked');
      return;
    }
    // Issue a recovery code right away: in a zero-knowledge vault it is the only way back after a password reset.
    try {
      const kekBytes = await deriveMasterKekBytes(password, res.user.id);
      try {
        const { record, output } = await buildRecoveryKit(kekBytes, res.user.id, { mode: 'code' });
        await api.saveRecoveryKit(record);
        if (opId === authOpIdRef.current) setPendingRecoveryKit(output);
      } finally {
        kekBytes.fill(0);
      }
    } catch {
      // Non-fatal: the vault works without a kit, and one can be created from Security & recovery.
    }
  };

  const logout = async (): Promise<LogoutResult> => {
    ++authOpIdRef.current;
    setIsLoggingOut(true);
    let serverInvalidated = false;
    let errorMsg: string | undefined;

    try {
      await api.logout();
      serverInvalidated = true;
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : 'Server session revocation failed';
    } finally {
      // Fail-closed on the client: always clear client authentication and session state immediately
      teardownSession(
        errorMsg ? 'Signed out locally. Server could not be contacted to invalidate remote session.' : null
      );
      setIsLoggingOut(false);
    }

    return {
      success: true,
      serverInvalidated,
      error: errorMsg,
    };
  };

  // Auto-lock after inactivity. Activity also keeps the session-stored key from expiring.
  useEffect(() => {
    if (!masterKek || !user) return;
    let lastActive = Date.now();
    let lastTouch = Date.now();
    const onActivity = () => {
      lastActive = Date.now();
      if (lastActive - lastTouch > 60_000) {
        lastTouch = lastActive;
        void touchVaultKek(user.id);
      }
    };
    const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'wheel', 'touchstart'];
    events.forEach((e) => window.addEventListener(e, onActivity, { passive: true }));
    const timer = window.setInterval(() => {
      if (Date.now() - lastActive >= VAULT_IDLE_TIMEOUT_MS) lockVault();
    }, 30_000);
    return () => {
      events.forEach((e) => window.removeEventListener(e, onActivity));
      window.clearInterval(timer);
    };
  }, [masterKek, user?.id]);

  const clearLogoutNotice = () => {
    setLogoutNotice(null);
  };

  const isLoading = authState === 'loading';

  return (
    <AuthContext.Provider
      value={{
        user,
        authState,
        isLoading,
        isLoggingOut,
        sessionEpoch,
        logoutNotice,
        clearLogoutNotice,
        login,
        register,
        logout,
        teardownSession,
        sharingPrivateKey,
        sharingKeyVersion,
        masterKek,
        isVaultUnlocked: Boolean(masterKek),
        vaultLockReason: masterKek ? null : vaultLockReason,
        unlockVault,
        lockVault,
        pendingRecoveryKit,
        dismissPendingRecoveryKit: () => setPendingRecoveryKit(null),
        ensureSharingKeypair: () => ensureSharingKeypair(),
        getSharingPrivateKeyForVersion,
        unwrapShareKey,
        rotateSharingKeypair,
        createRecoveryKit,
        recoverVault,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextType {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within an AuthProvider');
  return ctx;
}
