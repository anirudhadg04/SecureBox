import { base64ToBytes, bytesToBase64 } from '../encoding/base64';
/**
 * Web Crypto API utilities for recipient-bound document key sharing.
 * Uses standard ECDH with NIST P-256 curve, HKDF-SHA256, and AES-256-GCM.
 */

export interface EcdhKeyPairJwk {
  publicKeyJwk: JsonWebKey;
  privateKeyJwk: JsonWebKey;
}

/**
 * Generates a fresh ECDH keypair on the P-256 curve.
 */
export async function generateSharingKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    {
      name: 'ECDH',
      namedCurve: 'P-256',
    },
    true, // extractable
    ['deriveKey', 'deriveBits']
  );
}

/**
 * Exports a CryptoKey to JWK format.
 */
export async function exportKeyToJwk(key: CryptoKey): Promise<JsonWebKey> {
  return crypto.subtle.exportKey('jwk', key);
}

/**
 * Imports a public JWK into an ECDH CryptoKey.
 */
export async function importPublicJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'jwk',
    jwk,
    {
      name: 'ECDH',
      namedCurve: 'P-256',
    },
    true,
    []
  );
}

/**
 * Imports a private JWK into an ECDH CryptoKey.
 */
export async function importPrivateJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'jwk',
    jwk,
    {
      name: 'ECDH',
      namedCurve: 'P-256',
    },
    true,
    ['deriveKey', 'deriveBits']
  );
}

/**
 * Wraps (encrypts) a 256-bit AES document key specifically for a recipient's ECDH public key.
 *
 * Protocol:
 * 1. Generate an ephemeral ECDH keypair.
 * 2. Perform ECDH key agreement between sender's ephemeral private key and recipient's public key.
 * 3. Derive a 256-bit AES-GCM wrapping key via HKDF (SHA-256) bound to context info.
 * 4. Encrypt the raw 32-byte AES document key using AES-256-GCM.
 * 5. Return the ephemeral public key (JWK) and the wrapped key package (nonce + ciphertext + tag).
 */
export async function wrapKeyForRecipient(
  documentKeyBytes: Uint8Array,
  recipientPublicKeyJwk: JsonWebKey,
  contextInfo: string
): Promise<{
  ephemeralPublicKeyJwk: JsonWebKey;
  wrappedKeyBase64: string;
}> {
  const recipientPublicKey = await importPublicJwk(recipientPublicKeyJwk);
  const ephemeralKeyPair = await generateSharingKeyPair();

  // Derive shared secret
  const sharedBits = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: recipientPublicKey,
    },
    ephemeralKeyPair.privateKey,
    256
  );

  // Import shared secret into HKDF key
  const hkdfKey = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );

  // Derive AES-256-GCM wrapping key
  const wrappingKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32), // zero salt
      info: new TextEncoder().encode(contextInfo),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );

  // Encrypt the document key
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const encryptedKey = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: nonce,
      additionalData: new TextEncoder().encode(contextInfo),
    },
    wrappingKey,
    documentKeyBytes as BufferSource
  );

  // Package nonce (12B) + encryptedKey
  const combined = new Uint8Array(nonce.length + encryptedKey.byteLength);
  combined.set(nonce, 0);
  combined.set(new Uint8Array(encryptedKey), nonce.length);

  const ephemeralPublicKeyJwk = await exportKeyToJwk(ephemeralKeyPair.publicKey);
  const wrappedKeyBase64 = bytesToBase64(combined);

  return {
    ephemeralPublicKeyJwk,
    wrappedKeyBase64,
  };
}

/**
 * Unwraps (decrypts) a wrapped document key using the recipient's ECDH private key
 * and the sender's ephemeral public key.
 */
export async function unwrapKeyAsRecipient(
  wrappedKeyBase64: string,
  ephemeralPublicKeyJwk: JsonWebKey,
  recipientPrivateKey: CryptoKey,
  contextInfo: string
): Promise<Uint8Array> {
  const ephemeralPublicKey = await importPublicJwk(ephemeralPublicKeyJwk);

  // Perform ECDH key agreement
  const sharedBits = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: ephemeralPublicKey,
    },
    recipientPrivateKey,
    256
  );

  // Import shared secret into HKDF key
  const hkdfKey = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );

  // Derive AES-256-GCM wrapping key
  const wrappingKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32),
      info: new TextEncoder().encode(contextInfo),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  // Decode wrapped package
  const binaryString = atob(wrappedKeyBase64);
  const combined = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    combined[i] = binaryString.charCodeAt(i);
  }

  if (combined.length < 12 + 16) {
    throw new Error('Invalid wrapped key payload size.');
  }

  const nonce = combined.slice(0, 12);
  const ciphertextWithTag = combined.slice(12);

  const decryptedRaw = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: nonce,
      additionalData: new TextEncoder().encode(contextInfo),
    },
    wrappingKey,
    ciphertextWithTag as BufferSource
  );

  return new Uint8Array(decryptedRaw);
}

const KEK_PBKDF2_ITERATIONS = 600_000;

export interface KekEnvelope {
  v: 1;
  alg: 'AES-256-GCM';
  iv: string;
  ct: string;
}


/**
 * Derives a non-extractable 256-bit AES-GCM Master Key Encryption Key (KEK)
 * from the user's passphrase and immutable user ID using PBKDF2-SHA256.
 */
export async function deriveMasterKek(password: string, userId: string): Promise<CryptoKey> {
  if (!password || !userId) {
    throw new Error('Password and user ID are required to derive the vault KEK.');
  }
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: enc.encode(`SecureBox:KEK:v1:${userId}`),
      iterations: KEK_PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Derives the same 256-bit KEK as deriveMasterKek, but as raw bytes. Used only transiently,
 * to escrow the KEK under a recovery key; callers must zero the result when done.
 */
export async function deriveMasterKekBytes(password: string, userId: string): Promise<Uint8Array> {
  if (!password || !userId) {
    throw new Error('Password and user ID are required to derive the vault KEK.');
  }
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), { name: 'PBKDF2' }, false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: enc.encode(`SecureBox:KEK:v1:${userId}`),
      iterations: KEK_PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    256
  );
  return new Uint8Array(bits);
}

/** Imports raw KEK bytes as a non-extractable AES-GCM key. */
export async function importMasterKekBytes(raw: Uint8Array): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error('Vault KEK must be 32 bytes.');
  return crypto.subtle.importKey('raw', raw as BufferSource, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Seals bytes into a KEK envelope string under any AES-GCM key, bound to `aad`. */
export async function sealEnvelope(plaintext: Uint8Array, key: CryptoKey, aad: string): Promise<string> {
  return encryptWithKek(plaintext, key, aad);
}

/** Opens a KEK envelope string sealed by sealEnvelope. Throws on wrong key, AAD, or tampering. */
export async function openEnvelope(payload: string, key: CryptoKey, aad: string): Promise<Uint8Array> {
  return decryptWithKek(payload, key, aad);
}

async function encryptWithKek(plaintext: Uint8Array, kek: CryptoKey, aad: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: new TextEncoder().encode(aad),
    },
    kek,
    plaintext as BufferSource
  );

  const envelope: KekEnvelope = {
    v: 1,
    alg: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(ct)),
  };
  return JSON.stringify(envelope);
}

async function decryptWithKek(payload: string, kek: CryptoKey, aad: string): Promise<Uint8Array> {
  let parsed: Partial<KekEnvelope>;
  try {
    parsed = JSON.parse(payload);
  } catch {
    throw new Error('Invalid encrypted key envelope format.');
  }

  if (parsed.v !== 1 || parsed.alg !== 'AES-256-GCM' || typeof parsed.iv !== 'string' || typeof parsed.ct !== 'string') {
    throw new Error('Unsupported or malformed key envelope.');
  }

  const iv = base64ToBytes(parsed.iv);
  const ct = base64ToBytes(parsed.ct);
  if (iv.length !== 12 || ct.length < 16) {
    throw new Error('Invalid key envelope nonce or ciphertext length.');
  }

  const decrypted = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv as BufferSource,
      additionalData: new TextEncoder().encode(aad),
    },
    kek,
    ct as BufferSource
  );
  return new Uint8Array(decrypted);
}

/**
 * Checks whether a serialized string is a Stage-1 KEK-encrypted envelope.
 */
export function isKekEnvelope(payload: string): boolean {
  try {
    const parsed = JSON.parse(payload);
    return parsed?.v === 1 && parsed?.alg === 'AES-256-GCM' && typeof parsed?.iv === 'string' && typeof parsed?.ct === 'string';
  } catch {
    return false;
  }
}

/**
 * Encrypts the user's ECDH P-256 private JWK with their client-derived KEK before upload.
 */
export async function wrapPrivateJwkWithKek(
  privateJwk: JsonWebKey,
  kek: CryptoKey,
  userId: string
): Promise<string> {
  const bytes = new TextEncoder().encode(JSON.stringify(privateJwk));
  return encryptWithKek(bytes, kek, `SecureBox:PrivateJwk:v1:${userId}`);
}

/**
 * Decrypts the user's ECDH P-256 private JWK using their client-derived KEK.
 */
export async function unwrapPrivateJwkWithKek(
  encryptedPayload: string,
  kek: CryptoKey,
  userId: string
): Promise<JsonWebKey> {
  const decrypted = await decryptWithKek(encryptedPayload, kek, `SecureBox:PrivateJwk:v1:${userId}`);
  return JSON.parse(new TextDecoder().decode(decrypted)) as JsonWebKey;
}

/**
 * Encrypts a document's 256-bit AES key (hex) with the owner's KEK before upload.
 */
export async function wrapOwnerKeyWithKek(
  keyHex: string,
  kek: CryptoKey,
  userId: string
): Promise<string> {
  const trimmed = keyHex.trim();
  if (!trimmed) {
    throw new Error('Document key cannot be empty.');
  }
  const bytes = new TextEncoder().encode(trimmed);
  return encryptWithKek(bytes, kek, `SecureBox:OwnerDocKey:v1:${userId}`);
}

/**
 * Decrypts a document's wrapped owner key using the owner's KEK.
 */
export async function unwrapOwnerKeyWithKek(
  wrappedKeyOwner: string,
  kek: CryptoKey,
  userId: string
): Promise<string> {
  const decrypted = await decryptWithKek(wrappedKeyOwner, kek, `SecureBox:OwnerDocKey:v1:${userId}`);
  return new TextDecoder().decode(decrypted);
}
