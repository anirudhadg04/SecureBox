import { describe, expect, it } from 'vitest';
import {
  generateSharingKeyPair,
  exportKeyToJwk,
  wrapKeyForRecipient,
  unwrapKeyAsRecipient,
  deriveMasterKek,
  wrapPrivateJwkWithKek,
  unwrapPrivateJwkWithKek,
  wrapOwnerKeyWithKek,
  unwrapOwnerKeyWithKek,
  isKekEnvelope,
} from '../../src/core/crypto/sharingKeyUtils';

describe('Recipient-Bound Asymmetric Key Sharing Engine (ECDH P-256 + HKDF + AES-GCM)', () => {
  it('correctly wraps a 256-bit AES document key and allows only the intended recipient to unwrap it', async () => {
    // 1. Generate document AES-256 key
    const docKeyBytes = crypto.getRandomValues(new Uint8Array(32));

    // 2. Generate Recipient (User B) ECDH KeyPair
    const recipientKeyPair = await generateSharingKeyPair();
    const recipientPublicJwk = await exportKeyToJwk(recipientKeyPair.publicKey);

    // 3. Sender (User A) wraps the key for User B with contextual binding
    const contextInfo = 'doc-uuid-1234:sender-alice:recipient-bob:v1';
    const { ephemeralPublicKeyJwk, wrappedKeyBase64 } = await wrapKeyForRecipient(
      docKeyBytes,
      recipientPublicJwk,
      contextInfo
    );

    expect(wrappedKeyBase64).toBeDefined();
    expect(ephemeralPublicKeyJwk).toBeDefined();

    // 4. Recipient unwraps the key
    const unwrappedBytes = await unwrapKeyAsRecipient(
      wrappedKeyBase64,
      ephemeralPublicKeyJwk,
      recipientKeyPair.privateKey,
      contextInfo
    );

    // 5. Must match bit-for-bit
    expect(unwrappedBytes).toEqual(docKeyBytes);
  });

  it('fails if an unauthorized user tries to unwrap the key with their own private key', async () => {
    const docKeyBytes = crypto.getRandomValues(new Uint8Array(32));
    const intendedRecipientKeyPair = await generateSharingKeyPair();
    const attackerKeyPair = await generateSharingKeyPair();

    const intendedPublicJwk = await exportKeyToJwk(intendedRecipientKeyPair.publicKey);
    const contextInfo = 'doc-uuid-1234:alice:bob';

    const { ephemeralPublicKeyJwk, wrappedKeyBase64 } = await wrapKeyForRecipient(
      docKeyBytes,
      intendedPublicJwk,
      contextInfo
    );

    // Attacker tries to unwrap with attacker's private key
    await expect(
      unwrapKeyAsRecipient(
        wrappedKeyBase64,
        ephemeralPublicKeyJwk,
        attackerKeyPair.privateKey,
        contextInfo
      )
    ).rejects.toThrow();
  });

  it('fails if the context binding (e.g. document ID or recipient) is altered', async () => {
    const docKeyBytes = crypto.getRandomValues(new Uint8Array(32));
    const recipientKeyPair = await generateSharingKeyPair();
    const recipientPublicJwk = await exportKeyToJwk(recipientKeyPair.publicKey);

    const originalContext = 'doc-1234:alice:bob';
    const tamperedContext = 'doc-9999:alice:bob';

    const { ephemeralPublicKeyJwk, wrappedKeyBase64 } = await wrapKeyForRecipient(
      docKeyBytes,
      recipientPublicJwk,
      originalContext
    );

    // Attempt unwrap with mismatched context
    await expect(
      unwrapKeyAsRecipient(
        wrappedKeyBase64,
        ephemeralPublicKeyJwk,
        recipientKeyPair.privateKey,
        tamperedContext
      )
    ).rejects.toThrow();
  });

  it('wraps and unwraps ECDH private JWK and owner AES key using client-derived KEK', async () => {
    const userId = 'user-uuid-123';
    const kek = await deriveMasterKek('StrongPassphrase!42', userId);
    const wrongKek = await deriveMasterKek('WrongPassphrase!42', userId);
    const otherUserKek = await deriveMasterKek('StrongPassphrase!42', 'user-uuid-999');

    const pair = await generateSharingKeyPair();
    const privateJwk = await exportKeyToJwk(pair.privateKey);

    const wrappedPriv = await wrapPrivateJwkWithKek(privateJwk, kek, userId);
    expect(isKekEnvelope(wrappedPriv)).toBe(true);
    expect(wrappedPriv).not.toContain(privateJwk.d!);

    const unwrappedPriv = await unwrapPrivateJwkWithKek(wrappedPriv, kek, userId);
    expect(unwrappedPriv.d).toBe(privateJwk.d);

    await expect(unwrapPrivateJwkWithKek(wrappedPriv, wrongKek, userId)).rejects.toThrow();
    await expect(unwrapPrivateJwkWithKek(wrappedPriv, otherUserKek, 'user-uuid-999')).rejects.toThrow();

    const docKeyHex = '4f9a12c8b73e65d0a1b2c3d4e5f678904f9a12c8b73e65d0a1b2c3d4e5f67890';
    const wrappedOwner = await wrapOwnerKeyWithKek(docKeyHex, kek, userId);
    expect(isKekEnvelope(wrappedOwner)).toBe(true);
    expect(wrappedOwner).not.toContain(docKeyHex);

    const unwrappedOwner = await unwrapOwnerKeyWithKek(wrappedOwner, kek, userId);
    expect(unwrappedOwner).toBe(docKeyHex);

    await expect(unwrapOwnerKeyWithKek(wrappedOwner, wrongKek, userId)).rejects.toThrow();
  });
});
