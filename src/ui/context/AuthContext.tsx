import React, { createContext, useContext, useEffect, useState } from 'react';
import { api, User } from '../../services/api';
import {
  generateSharingKeyPair,
  exportKeyToJwk,
  importPrivateJwk,
  deriveMasterKek,
  wrapPrivateJwkWithKek,
  unwrapPrivateJwkWithKek,
  isKekEnvelope,
} from '../../core/crypto/sharingKeyUtils';

export type AuthState = 'loading' | 'authenticated' | 'unauthenticated';

export interface LogoutResult {
  success: boolean;
  serverInvalidated: boolean;
  error?: string;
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
  masterKek: CryptoKey | null;
  isVaultUnlocked: boolean;
  unlockVault: (password: string) => Promise<void>;
  ensureSharingKeypair: () => Promise<CryptoKey | null>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [authState, setAuthState] = useState<AuthState>('loading');
  const [isLoggingOut, setIsLoggingOut] = useState<boolean>(false);
  const [sessionEpoch, setSessionEpoch] = useState<number>(0);
  const [logoutNotice, setLogoutNotice] = useState<string | null>(null);
  const [sharingPrivateKey, setSharingPrivateKey] = useState<CryptoKey | null>(null);
  const [masterKek, setMasterKek] = useState<CryptoKey | null>(null);

  const userRef = React.useRef<User | null>(null);
  userRef.current = user;

  const masterKekRef = React.useRef<CryptoKey | null>(null);
  masterKekRef.current = masterKek;

  const authOpIdRef = React.useRef<number>(0);

  const teardownSession = (notice?: string | null) => {
    setUser(null);
    setAuthState('unauthenticated');
    setSharingPrivateKey(null);
    setMasterKek(null);
    setSessionEpoch((prev) => prev + 1);
    api.setCsrfToken(null);
    api.cancelPendingRequests();
    if (notice !== undefined) {
      setLogoutNotice(notice);
    }
  };

  const ensureSharingKeypair = async (
    explicitKek?: CryptoKey,
    explicitUserId?: string
  ): Promise<CryptoKey | null> => {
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
          await api.saveSharingKeypair({
            publicKeyJwk: existing.publicKeyJwk,
            encryptedPrivateKey: wrapped,
          });
        }
        const privKey = await importPrivateJwk(privateJwk);
        setSharingPrivateKey(privKey);
        return privKey;
      } else {
        // Generate new keypair and encrypt private key client-side before upload
        const pair = await generateSharingKeyPair();
        const publicJwk = await exportKeyToJwk(pair.publicKey);
        const privateJwk = await exportKeyToJwk(pair.privateKey);
        const encryptedPrivateKey = await wrapPrivateJwkWithKek(privateJwk, kek, uid);

        await api.saveSharingKeypair({
          publicKeyJwk: publicJwk,
          encryptedPrivateKey,
        });

        setSharingPrivateKey(pair.privateKey);
        return pair.privateKey;
      }
    } catch {
      return null;
    }
  };

  const unlockVault = async (password: string): Promise<void> => {
    const currentUser = userRef.current;
    if (!currentUser) {
      throw new Error('You must be signed in to unlock your vault.');
    }
    const kek = await deriveMasterKek(password, currentUser.id);
    const privKey = await ensureSharingKeypair(kek, currentUser.id);
    if (!privKey) {
      throw new Error('Incorrect password — could not unlock your vault keys.');
    }
    setMasterKek(kek);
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
          setUser(currentUser);
          setAuthState('authenticated');
          // On cookie-restored reload, masterKek stays null until the user unlocks their vault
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
    setAuthState('authenticated');
    setSessionEpoch((prev) => prev + 1);
    const kek = await deriveMasterKek(password, res.user.id);
    setMasterKek(kek);
    await ensureSharingKeypair(kek, res.user.id);
  };

  const register = async (username: string, email: string, password: string) => {
    const opId = ++authOpIdRef.current;

    if (userRef.current) {
      teardownSession(null);
    }

    const res = await api.register(username, email, password);
    if (opId !== authOpIdRef.current) return;

    setUser(res.user);
    setAuthState('authenticated');
    setSessionEpoch((prev) => prev + 1);
    const kek = await deriveMasterKek(password, res.user.id);
    setMasterKek(kek);
    await ensureSharingKeypair(kek, res.user.id);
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
        masterKek,
        isVaultUnlocked: Boolean(masterKek),
        unlockVault,
        ensureSharingKeypair: () => ensureSharingKeypair(),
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
