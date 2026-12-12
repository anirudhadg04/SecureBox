import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { api, Credential, KeyParams, User } from '../../services/api';
import {
  derivePasswordKeys,
  generateVaultKeyBytes,
  isArgon2,
  newArgon2Params,
  PasswordKeys,
  sameKdf,
  unwrapVaultKey,
  VaultKeyWrap,
  wrapVaultKey,
} from '../../core/crypto/passwordKdf';
import {
  generateSharingKeyPair,
  exportKeyToJwk,
  importPrivateJwk,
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
import {
  answerSessionPeers,
  clearVaultKek,
  clearVaultKekIfExpired,
  getRememberUnlock,
  loadVaultKek,
  saveVaultKek,
  setRememberUnlock as storeRememberUnlock,
  touchVaultKek,
  VAULT_IDLE_TIMEOUT_MS,
} from './vaultSessionStore';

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
/** Phrase the user types to confirm deleting an unrecoverable vault. Must match the server. */
export const RESET_VAULT_CONFIRMATION = 'DELETE MY VAULT';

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
  /** Re-reads the signed-in account from the server (e.g. after its email was confirmed); keys untouched. */
  refreshUser: () => Promise<void>;
  login: (identifier: string, password: string) => Promise<void>;
  register: (username: string, email: string, password: string) => Promise<void>;
  /** Completes an emailed password reset; derives the new credentials in the browser. */
  completePasswordReset: (token: string, newPassword: string) => Promise<void>;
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
  /** Per-browser: keep the vault unlocked across page reloads (key stored on disk) or memory only. */
  rememberUnlock: boolean;
  setRememberUnlock: (remember: boolean) => Promise<void>;
  /** A recovery kit the user has not yet confirmed saving (issued at sign-up, on request, or after recovery). */
  pendingRecoveryKit: RecoveryKitOutput | null;
  /** Records on the server that the user stored the pending code; only then does the kit count as active. */
  confirmPendingRecoveryKit: () => Promise<void>;
  ensureSharingKeypair: () => Promise<CryptoKey | null>;
  /** Private key matching the key version a share was wrapped to (current or retired). */
  getSharingPrivateKeyForVersion: (keyVersion: number) => Promise<CryptoKey>;
  /** Unwraps a share's document key with whichever of our key versions it targets. */
  unwrapShareKey: (share: { document_id: string; wrapped_key_recipient: string; ephemeralPublicKeyJwk: JsonWebKey; recipient_key_version?: number }) => Promise<Uint8Array>;
  rotateSharingKeypair: () => Promise<{ keyVersion: number; rewrappedShares: number; skippedShares: number }>;
  createRecoveryKit: (password: string, options: RecoveryKitOptions) => Promise<RecoveryKitOutput>;
  recoverVault: (currentPassword: string, recoverySecret: Uint8Array) => Promise<{ documents: number; newKit: RecoveryKitOutput | null }>;
  /** Re-seals a vault still locked under the pre-reset password so the current password opens it. */
  migrateFromPreviousPassword: (previousPassword: string, currentPassword: string) => Promise<{ documents: number }>;
  /** Last resort: starts an empty vault; the unreadable one is kept as a restore point for 7 days. */
  startFreshVault: (currentPassword: string) => Promise<{ deletedDocuments: number }>;
  /** Brings back a restore point (an earlier vault or replaced keys). `unlocked`: the password opened it. */
  restoreRestorePoint: (password: string, id: string) => Promise<{ documents: number; unlocked: boolean }>;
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
  /** The code to show plus its sealed KEK, which identifies exactly this kit when confirming. */
  const [pendingKit, setPendingKit] = useState<{ output: RecoveryKitOutput; wrappedKek: string } | null>(null);
  const setPendingRecoveryKit = (output: RecoveryKitOutput | null, wrappedKek?: string) =>
    setPendingKit(output && wrappedKek ? { output, wrappedKek } : null);
  const channelRef = React.useRef<BroadcastChannel | null>(null);
  const [rememberUnlock, setRememberUnlockState] = useState<boolean>(() => getRememberUnlock());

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
    keyParamsRef.current = null;
    void clearVaultKek();
    setSessionEpoch((prev) => prev + 1);
    api.setCsrfToken(null);
    api.cancelPendingRequests();
    if (notice !== undefined) {
      setLogoutNotice(notice);
    }
  };

  /** `isNewAccount`: the account was just created, so there is no keypair to look up. */
  const ensureSharingKeypair = async (explicitKek?: CryptoKey, explicitUserId?: string, isNewAccount = false): Promise<CryptoKey | null> => {
    const kek = explicitKek ?? masterKekRef.current;
    const uid = explicitUserId ?? userRef.current?.id;
    if (!kek || !uid) {
      return null;
    }

    try {
      const existing = isNewAccount ? null : await api.getMyKeypair();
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

  /**
   * `persist`: store the key for this browser session. Only a fresh unlock (password or recovery)
   * stores it; restoring a stored key must not re-store it, or reloads would reset its lifetime.
   */
  const unlockWithKek = async (kek: CryptoKey, uid: string, persist = true, isNewAccount = false): Promise<boolean> => {
    const privKey = await ensureSharingKeypair(kek, uid, isNewAccount);
    if (!privKey) return false;
    setMasterKek(kek);
    setVaultLockReason(null);
    if (persist) await saveVaultKek(uid, kek);
    return true;
  };

  /** The account's KDF parameters and sealed vault key; cached for the session, cleared on teardown. */
  const keyParamsRef = React.useRef<KeyParams | null>(null);
  const getKeyParams = async (fresh = false): Promise<KeyParams> => {
    if (fresh || !keyParamsRef.current) keyParamsRef.current = await api.getKeyParams();
    return keyParamsRef.current;
  };

  /**
   * Proof of `password` for the server: authKey derived with the account's parameters, or the raw
   * password only while the account is still legacy. `derived` is reused when its parameters match.
   */
  const credentialFor = async (password: string, derived?: PasswordKeys | null): Promise<{ credential: Credential; keys: PasswordKeys | null }> => {
    const { authKdf } = await getKeyParams();
    if (!isArgon2(authKdf)) return { credential: { password }, keys: null };
    const keys = derived && sameKdf(derived.kdf, authKdf) ? derived : await derivePasswordKeys(password, authKdf);
    return { credential: { authKey: keys.authKey }, keys };
  };

  const isAccountPassword = async (password: string, derived?: PasswordKeys | null): Promise<boolean> => {
    try {
      return await api.verifyPassword((await credentialFor(password, derived)).credential);
    } catch {
      return false;
    }
  };

  /** Moves a legacy account to authKey sign-in (the server verifies the legacy password). */
  const upgradeAuthIfLegacy = async (password: string): Promise<PasswordKeys | null> => {
    const kp = await getKeyParams();
    if (isArgon2(kp.authKdf)) return null;
    const keys = await derivePasswordKeys(password, newArgon2Params());
    keyParamsRef.current = await api.upgradeAuth({ password, authKey: keys.authKey, kdf: keys.kdf });
    return keys;
  };

  /**
   * Opens the key that protects the vault with `password`: the random vault key for v2 vaults,
   * or the password-derived KEK for legacy ones (valid only if it opens our sharing key).
   * Returns raw bytes the caller must zero, or null if this password does not open the vault.
   */
  const openVaultKeyBytes = async (
    password: string,
    uid: string,
    kp: KeyParams,
    derived?: PasswordKeys | null
  ): Promise<{ bytes: Uint8Array; legacy: boolean } | null> => {
    if (kp.vaultKeyWrap) {
      const wrap = kp.vaultKeyWrap;
      try {
        const keys = derived && sameKdf(derived.kdf, wrap.kdf) ? derived : await derivePasswordKeys(password, wrap.kdf);
        return { bytes: await unwrapVaultKey(wrap, keys), legacy: false };
      } catch {
        return null;
      }
    }
    const bytes = await deriveMasterKekBytes(password, uid);
    try {
      const keypair = await api.getMyKeypair();
      if (keypair) await unwrapPrivateJwkWithKek(keypair.encryptedPrivateKey, await importMasterKekBytes(bytes), uid);
      return { bytes, legacy: true };
    } catch {
      bytes.fill(0);
      return null;
    }
  };

  /**
   * Accounts without an active recovery kit are one password reset away from losing everything,
   * so issue one (shown once, app-wide) whenever we hold the key that protects the vault.
   * Takes ownership of `vaultKeyBytes` and zeroes them.
   */
  const issueKitIfMissing = async (vaultKeyBytes: Uint8Array, uid: string, isNewAccount = false): Promise<void> => {
    try {
      const existing = isNewAccount ? null : await api.getRecoveryKit();
      // A confirmed kit, or one another tab is showing right now, needs nothing from us.
      if (existing && (existing.confirmed || Date.now() - existing.createdAt < 10 * 60 * 1000)) return;
      const { record, output } = await buildRecoveryKit(vaultKeyBytes, uid, { mode: 'code' });
      // ifAbsent makes the server the arbiter: if two tabs race, only one code is ever shown.
      if (!(await api.saveRecoveryKit(record, { ifAbsent: true }))) return;
      if (userRef.current?.id === uid) setPendingRecoveryKit(output, record.wrappedKek);
    } catch {
      // Non-fatal: one can still be created from Security & recovery.
    } finally {
      vaultKeyBytes.fill(0);
    }
  };

  const confirmPendingRecoveryKit = async (): Promise<void> => {
    if (!pendingKit) return;
    await api.confirmRecoveryKit(pendingKit.wrappedKek);
    setPendingKit(null);
  };

  /**
   * Moves a legacy vault (keys under a password-derived KEK) to a fresh random vault key sealed
   * under the current password, in one atomic, password-verified server swap, with a new
   * recovery kit (the old one sealed the legacy KEK). Upgrades the sign-in first if needed.
   */
  const migrateLegacyVault = async (
    oldKekBytes: Uint8Array,
    currentPassword: string,
    uid: string,
    kitOptions: RecoveryKitOptions,
    derived?: PasswordKeys | null
  ): Promise<{ documents: number; newKit: RecoveryKitOutput }> => {
    const upgraded = await upgradeAuthIfLegacy(currentPassword);
    const { credential, keys } = await credentialFor(currentPassword, upgraded ?? derived);
    if (!keys) throw new Error('Could not upgrade this account. Please try again.');
    const vaultKey = generateVaultKeyBytes();
    try {
      const oldKek = await importMasterKekBytes(oldKekBytes);
      const newKek = await importMasterKekBytes(vaultKey);
      const current = masterKekRef.current;

      // Everything must open with the old key (or, for items made since, the key in use now).
      const rewrap = async <T,>(open: (k: CryptoKey) => Promise<T>, seal: (v: T) => Promise<string>, label: string): Promise<string> => {
        for (const k of current && current !== oldKek ? [oldKek, current] : [oldKek]) {
          try {
            return await seal(await open(k));
          } catch {
            // try the next candidate
          }
        }
        throw new Error(`Could not open ${label} with the recovered key. Nothing was changed.`);
      };

      const keypair = await api.getMyKeypair();
      const encryptedPrivateKey = keypair
        ? await rewrap((k) => unwrapPrivateJwkWithKek(keypair.encryptedPrivateKey, k, uid), (jwk) => wrapPrivateJwkWithKek(jwk, newKek, uid), 'your sharing key')
        : null;

      const { keys: retired } = keypair ? await api.getKeypairHistory() : { keys: [] };
      const history = [];
      for (const r of retired) {
        history.push({
          keyVersion: r.keyVersion,
          encryptedPrivateKey: await rewrap(
            (k) => unwrapPrivateJwkWithKek(r.encryptedPrivateKey, k, uid),
            (jwk) => wrapPrivateJwkWithKek(jwk, newKek, uid),
            `retired sharing key v${r.keyVersion}`
          ),
        });
      }

      // Recently deleted documents too: they must stay readable if restored.
      const [{ documents: live }, { documents: deleted }] = await Promise.all([api.listDocuments(), api.listDeletedDocuments()]);
      const docs = [...live, ...deleted];
      const documents = [];
      for (const d of docs) {
        documents.push({
          id: d.id,
          wrappedKeyOwner: await rewrap((k) => unwrapOwnerKeyWithKek(d.wrapped_key_owner, k, uid), (hex) => wrapOwnerKeyWithKek(hex, newKek, uid), `"${d.name}"`),
        });
      }

      const vaultKeyWrap = await wrapVaultKey(vaultKey, keys);
      const { record, output } = await buildRecoveryKit(vaultKey, uid, kitOptions);
      await api.rekeyVault({ credential, vaultKeyWrap, encryptedPrivateKey, history, documents, recoveryKit: record });
      keyParamsRef.current = { ...(await getKeyParams()), vaultKeyWrap };

      retiredKeysRef.current = new Map();
      await unlockWithKek(newKek, uid);
      setPendingRecoveryKit(output, record.wrappedKek);
      return { documents: documents.length, newKit: output };
    } finally {
      vaultKey.fill(0);
    }
  };

  /**
   * Unlocks with `password`. When the password is also the account password, a legacy vault is
   * moved to a random vault key on the spot; otherwise a recovery code is issued if none is active.
   * Returns false if this password does not open the vault.
   */
  const unlockWithPassword = async (
    password: string,
    uid: string,
    opts: { accountPasswordKnown?: boolean; derived?: PasswordKeys | null } = {}
  ): Promise<boolean> => {
    const opened = await openVaultKeyBytes(password, uid, await getKeyParams(), opts.derived);
    if (!opened) return false;
    try {
      if (!(await unlockWithKek(await importMasterKekBytes(opened.bytes), uid))) return false;
      if (opened.legacy && (opts.accountPasswordKnown || (await isAccountPassword(password, opts.derived)))) {
        try {
          await migrateLegacyVault(opened.bytes, password, uid, { mode: 'code' }, opts.derived);
          return true;
        } catch {
          // Stays on the legacy key for now; the next unlock retries. The vault is open either way.
        }
      }
      void issueKitIfMissing(opened.bytes.slice(), uid);
      return true;
    } finally {
      opened.bytes.fill(0);
    }
  };

  const unlockVault = async (password: string): Promise<void> => {
    const currentUser = userRef.current;
    if (!currentUser) {
      throw new Error('You must be signed in to unlock your vault.');
    }
    if (await unlockWithPassword(password, currentUser.id)) return;
    // Another tab may have re-sealed the vault key or changed the password since we cached them.
    const cached = JSON.stringify(keyParamsRef.current);
    if (JSON.stringify(await getKeyParams(true).catch(() => null)) !== cached && (await unlockWithPassword(password, currentUser.id))) return;
    // Tell a typo apart from a vault still sealed under a pre-reset password.
    if (await isAccountPassword(password)) {
      setVaultLockReason('password_mismatch');
      throw new VaultUnlockError('password_mismatch', 'Your vault is still protected by your previous password.');
    }
    throw new VaultUnlockError('wrong_password', 'Incorrect password.');
  };

  /**
   * Forgets the vault keys in this tab. An explicit Lock also clears the stored key and locks every
   * other tab; an idle lock is local, since the user may still be active in another tab.
   */
  const lockVaultWith = ({ broadcast, clearStore }: { broadcast: boolean; clearStore: boolean }) => {
    const uid = userRef.current?.id;
    if (!uid) return;
    setCurrentSharingKey(null, null);
    retiredKeysRef.current = new Map();
    setMasterKek(null);
    setVaultLockReason('not_unlocked');
    void (clearStore ? clearVaultKek() : clearVaultKekIfExpired());
    if (broadcast) channelRef.current?.postMessage({ type: 'lock', userId: uid });
  };
  const lockVault = () => lockVaultWith({ broadcast: true, clearStore: true });

  const setRememberUnlock = async (remember: boolean): Promise<void> => {
    setRememberUnlockState(remember);
    await storeRememberUnlock(remember); // turning it off deletes the stored key right away
    const kek = masterKekRef.current;
    const uid = userRef.current?.id;
    if (remember && kek && uid) await saveVaultKek(uid, kek);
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
    if (!(await isAccountPassword(password))) throw new Error('Incorrect password.');
    // The kit must seal the key that actually protects the vault, or it would be useless.
    const opened = await openVaultKeyBytes(password, uid, await getKeyParams(true));
    if (!opened) throw new Error('This password does not match the key that protects your vault. Recover your vault first.');
    try {
      const { record, output } = await buildRecoveryKit(opened.bytes, uid, options);
      await api.saveRecoveryKit(record);
      // Shown app-wide; the kit counts as active only after the user confirms storing it.
      setPendingRecoveryKit(output, record.wrappedKek);
      return output;
    } finally {
      opened.bytes.fill(0);
    }
  };

  /**
   * Re-seals the vault key (unchanged) under the current password: the recovery kit stays valid
   * because it seals the vault key itself, and no document key has to change.
   */
  const resealVaultKey = async (vaultKey: Uint8Array, currentPassword: string, uid: string): Promise<void> => {
    const { credential, keys } = await credentialFor(currentPassword);
    if (!keys) throw new Error('Could not update this account. Please try again.');
    const vaultKeyWrap: VaultKeyWrap = await wrapVaultKey(vaultKey, keys);
    await api.putVaultKeyWrap(credential, vaultKeyWrap);
    keyParamsRef.current = { ...(await getKeyParams()), vaultKeyWrap };
    retiredKeysRef.current = new Map();
    if (!(await unlockWithKek(await importMasterKekBytes(vaultKey), uid))) throw new Error('Your vault key was restored but could not be opened.');
  };

  /** Checks that `key` opens our sharing key (when we have one) before trusting it. */
  const keyOpensVault = async (key: Uint8Array, uid: string): Promise<boolean> => {
    const keypair = await api.getMyKeypair();
    if (!keypair) return true;
    return unwrapPrivateJwkWithKek(keypair.encryptedPrivateKey, await importMasterKekBytes(key), uid).then(
      () => true,
      () => false
    );
  };

  const recoverVault: AuthContextType['recoverVault'] = async (currentPassword, recoverySecret) => {
    const uid = userRef.current?.id;
    if (!uid) throw new Error('You must be signed in to recover your vault.');
    // Verify first: re-sealing under a mistyped password would lock the vault for good.
    if (!(await isAccountPassword(currentPassword))) throw new Error('Incorrect account password.');
    await upgradeAuthIfLegacy(currentPassword);

    const kit = await api.getRecoveryKit();
    if (!kit) throw new Error('No recovery kit exists for this account.');
    const recovered = await openKekWithRecovery(kit.wrappedKek, recoverySecret, uid);
    try {
      if (!(await keyOpensVault(recovered, uid))) throw new Error('This recovery code does not match your vault.');
      const kp = await getKeyParams(true);
      if (kp.vaultKeyWrap) {
        await resealVaultKey(recovered, currentPassword, uid);
        // The code just worked, so it was clearly stored: count the kit as active.
        await api.confirmRecoveryKit(kit.wrappedKek).catch(() => {});
        const { documents } = await api.listDocuments();
        return { documents: documents.length, newKit: null };
      }
      const options: RecoveryKitOptions =
        kit.kind === 'shamir' && kit.threshold && kit.shareCount
          ? { mode: 'shamir', threshold: kit.threshold, shareCount: kit.shareCount }
          : { mode: 'code' };
      return await migrateLegacyVault(recovered, currentPassword, uid, options);
    } finally {
      recovered.fill(0);
    }
  };

  const migrateFromPreviousPassword: AuthContextType['migrateFromPreviousPassword'] = async (previousPassword, currentPassword) => {
    const uid = userRef.current?.id;
    if (!uid) throw new Error('You must be signed in.');
    if (!(await isAccountPassword(currentPassword))) throw new Error('Incorrect current password.');
    await upgradeAuthIfLegacy(currentPassword);
    // Prove the previous password really opens the vault before changing anything.
    const opened = await openVaultKeyBytes(previousPassword, uid, await getKeyParams(true));
    if (!opened) throw new Error("That isn't the password your vault was locked with.");
    try {
      if (!opened.legacy) {
        await resealVaultKey(opened.bytes, currentPassword, uid);
        void issueKitIfMissing(opened.bytes.slice(), uid);
        const { documents } = await api.listDocuments();
        return { documents: documents.length };
      }
      const { documents } = await migrateLegacyVault(opened.bytes, currentPassword, uid, { mode: 'code' });
      return { documents };
    } finally {
      opened.bytes.fill(0);
    }
  };

  /**
   * Swaps a restore point back in, then reopens the vault with `password` if the restored key
   * opens with it; otherwise the lock screen offers recovery (code or previous password).
   */
  const restoreRestorePoint: AuthContextType['restoreRestorePoint'] = async (password, id) => {
    const uid = userRef.current?.id;
    if (!uid) throw new Error('You must be signed in.');
    if (!(await isAccountPassword(password))) throw new Error('Incorrect password.');
    const { credential } = await credentialFor(password);
    const { documents } = await api.restoreRestorePoint(credential, id);
    await getKeyParams(true);
    lockVaultWith({ broadcast: true, clearStore: true });
    const unlocked = await unlockWithPassword(password, uid, { accountPasswordKnown: true });
    if (!unlocked) setVaultLockReason('password_mismatch');
    return { documents, unlocked };
  };

  const startFreshVault: AuthContextType['startFreshVault'] = async (currentPassword) => {
    const uid = userRef.current?.id;
    if (!uid) throw new Error('You must be signed in.');
    await upgradeAuthIfLegacy(currentPassword).catch(() => {
      throw new Error('Incorrect password.');
    });
    const { credential, keys } = await credentialFor(currentPassword);
    if (!keys) throw new Error('Could not update this account. Please try again.');
    const vaultKey = generateVaultKeyBytes();
    try {
      const vaultKeyWrap = await wrapVaultKey(vaultKey, keys);
      const { documents } = await api.resetVault(credential, RESET_VAULT_CONFIRMATION, vaultKeyWrap);
      keyParamsRef.current = { ...(await getKeyParams()), vaultKeyWrap };
      retiredKeysRef.current = new Map();
      // No keypair exists now, so unlocking creates a new one under the new vault key.
      if (!(await unlockWithKek(await importMasterKekBytes(vaultKey), uid))) {
        throw new Error('Your vault was cleared, but a new one could not be created. Reload and sign in again.');
      }
      await issueKitIfMissing(vaultKey.slice(), uid);
      return { deletedDocuments: documents };
    } finally {
      vaultKey.fill(0);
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
          if (storedKek && !(await unlockWithKek(storedKek, currentUser.id, false))) {
            void clearVaultKek();
          }
          if (opId !== authOpIdRef.current) return;
          setAuthState('authenticated');
        } else {
          // No live session (expired, or revoked elsewhere): never leave a usable key on disk.
          void clearVaultKek();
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

    // Derive authKey in the browser; only accounts not yet upgraded still send the password, once.
    const authKdf = await api.prelogin(identifier);
    let derived: PasswordKeys | null = isArgon2(authKdf) ? await derivePasswordKeys(password, authKdf) : null;
    const res = await api.login(identifier, derived ? { authKey: derived.authKey } : { password });
    if (opId !== authOpIdRef.current) return; // Stale request, discard

    setUser(res.user);
    userRef.current = res.user;
    keyParamsRef.current = res.keyParams;
    setAuthState('authenticated');
    setSessionEpoch((prev) => prev + 1);
    if (!isArgon2(res.keyParams.authKdf)) {
      // Legacy account: move it to authKey sign-in now, so the password is never sent again.
      derived = await upgradeAuthIfLegacy(password).catch(() => null);
    }
    if (!(await unlockWithPassword(password, res.user.id, { accountPasswordKnown: true, derived }))) {
      // The account password is right (the server just accepted it), so the vault predates a reset.
      setVaultLockReason('password_mismatch');
    }
  };

  const refreshUser = useCallback(async () => {
    const current = userRef.current;
    if (!current) return;
    const { user: fresh } = await api.getMe();
    // Only update the same account; a different or missing one is handled by the session checks.
    if (fresh && userRef.current?.id === fresh.id) {
      userRef.current = fresh;
      setUser(fresh);
    }
  }, []);

  const register = async (username: string, email: string, password: string) => {
    if (password.length < 8 || password.length > 128) throw new Error('Password must be between 8 and 128 characters.');
    const opId = ++authOpIdRef.current;

    if (userRef.current) {
      teardownSession(null);
    }

    // The server gets authKey and a vault key sealed under a key that never leaves this browser.
    const keys = await derivePasswordKeys(password, newArgon2Params());
    const vaultKey = generateVaultKeyBytes();
    try {
      const vaultKeyWrap = await wrapVaultKey(vaultKey, keys);
      const res = await api.register(username, email, { authKey: keys.authKey, kdf: keys.kdf, vaultKeyWrap });
      if (opId !== authOpIdRef.current) return;

      setUser(res.user);
      userRef.current = res.user;
      keyParamsRef.current = res.keyParams;
      setAuthState('authenticated');
      setSessionEpoch((prev) => prev + 1);
      // A brand-new account has no keypair or recovery kit yet: skip looking them up.
      if (!(await unlockWithKek(await importMasterKekBytes(vaultKey), res.user.id, true, true))) {
        setVaultLockReason('not_unlocked');
        return;
      }
      // Issue a recovery code right away: in a zero-knowledge vault it is the only way back after a password reset.
      if (opId === authOpIdRef.current) await issueKitIfMissing(vaultKey.slice(), res.user.id, true);
    } finally {
      vaultKey.fill(0);
    }
  };

  /** Email reset: new credentials derived here from the new password; the server never sees it. */
  const completePasswordReset = async (token: string, newPassword: string): Promise<void> => {
    if (newPassword.length < 8 || newPassword.length > 128) throw new Error('Password must be between 8 and 128 characters.');
    const keys = await derivePasswordKeys(newPassword, newArgon2Params());
    await api.resetPassword(token, { authKey: keys.authKey, kdf: keys.kdf });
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
      // The session cookie is shared, so every other tab is signed out too: tell them now.
      channelRef.current?.postMessage({ type: 'logout' });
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

  // While unlocked, vouch for this browser session to tabs opened next to this one.
  useEffect(() => answerSessionPeers((userId) => Boolean(masterKekRef.current) && userRef.current?.id === userId), []);

  // Lock and logout apply to every open tab of this origin.
  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined') return;
    const channel = new BroadcastChannel('securebox-vault');
    channelRef.current = channel;
    channel.onmessage = (e: MessageEvent<{ type?: string; userId?: string }>) => {
      if (!userRef.current) return;
      if (e.data?.type === 'lock' && e.data.userId === userRef.current.id) {
        lockVaultWith({ broadcast: false, clearStore: false });
      } else if (e.data?.type === 'logout') {
        ++authOpIdRef.current;
        teardownSession('You were signed out in another tab.');
      }
    };
    return () => {
      channel.close();
      channelRef.current = null;
    };
  }, []);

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
      if (Date.now() - lastActive >= VAULT_IDLE_TIMEOUT_MS) lockVaultWith({ broadcast: false, clearStore: false });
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
        refreshUser,
        login,
        register,
        completePasswordReset,
        logout,
        teardownSession,
        sharingPrivateKey,
        sharingKeyVersion,
        masterKek,
        isVaultUnlocked: Boolean(masterKek),
        vaultLockReason: masterKek ? null : vaultLockReason,
        unlockVault,
        lockVault,
        rememberUnlock,
        setRememberUnlock,
        pendingRecoveryKit: pendingKit?.output ?? null,
        confirmPendingRecoveryKit,
        ensureSharingKeypair: () => ensureSharingKeypair(),
        getSharingPrivateKeyForVersion,
        unwrapShareKey,
        rotateSharingKeypair,
        createRecoveryKit,
        recoverVault,
        migrateFromPreviousPassword,
        startFreshVault,
        restoreRestorePoint,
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
