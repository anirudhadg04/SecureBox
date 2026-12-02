import { describe, expect, it } from 'vitest';
import { combineShares, splitSecret } from '../../src/core/recovery/shamir';
import {
  combineRecoveryShares,
  formatRecoveryCode,
  generateRecoverySecret,
  openKekWithRecovery,
  parseRecoveryCode,
  sealKekForRecovery,
  splitRecoverySecret,
} from '../../src/core/recovery/recoveryKit';
import {
  deriveMasterKek,
  deriveMasterKekBytes,
  importMasterKekBytes,
  unwrapOwnerKeyWithKek,
  wrapOwnerKeyWithKek,
} from '../../src/core/crypto/sharingKeyUtils';

function subsets<T>(arr: T[], k: number): T[][] {
  if (k === 0) return [[]];
  if (arr.length < k) return [];
  const [head, ...rest] = arr;
  return [...subsets(rest, k - 1).map((s) => [head, ...s]), ...subsets(rest, k)];
}

describe('Stage 4: Shamir secret sharing over GF(256)', () => {
  it('every M-subset of N shares reconstructs the secret', () => {
    const secret = crypto.getRandomValues(new Uint8Array(20));
    const shares = splitSecret(secret, 5, 3);
    for (const subset of subsets(shares, 3)) {
      expect(combineShares(subset)).toEqual(secret);
    }
    expect(combineShares(shares)).toEqual(secret); // more than M also works
  });

  it('fewer than M shares do not reconstruct the secret', () => {
    const secret = crypto.getRandomValues(new Uint8Array(20));
    const shares = splitSecret(secret, 5, 3);
    for (const pair of subsets(shares, 2)) {
      expect(combineShares(pair)).not.toEqual(secret);
    }
  });

  it('validates parameters and inputs', () => {
    const s = new Uint8Array(4);
    expect(() => splitSecret(s, 3, 1)).toThrow();
    expect(() => splitSecret(s, 2, 3)).toThrow();
    expect(() => splitSecret(s, 256, 2)).toThrow();
    const shares = splitSecret(s, 3, 2);
    expect(() => combineShares([shares[0], shares[0]])).toThrow(/Duplicate/);
  });
});

describe('Stage 4: recovery codes and shares', () => {
  it('formats and parses a recovery code, case- and separator-insensitively', async () => {
    const secret = generateRecoverySecret();
    const code = await formatRecoveryCode(secret);
    expect(code).toMatch(/^SBRC-([0-9A-Z]{4}-){8}[0-9A-Z]{4}$/);
    expect(await parseRecoveryCode(code)).toEqual(secret);
    expect(await parseRecoveryCode(`  ${code.toLowerCase().replace(/-/g, ' - ')} `)).toEqual(secret);
  });

  it('detects a typo in a recovery code via its checksum', async () => {
    const code = await formatRecoveryCode(generateRecoverySecret());
    const i = code.length - 3;
    const typo = code.slice(0, i) + (code[i] === 'A' ? 'B' : 'A') + code.slice(i + 1);
    await expect(parseRecoveryCode(typo)).rejects.toThrow(/checksum|too/);
  });

  it('combines any M of N text shares, and rejects too few or mixed kits', async () => {
    const secret = generateRecoverySecret();
    const shares = await splitRecoverySecret(secret, 4, 2);
    expect(shares[0]).toMatch(/^SBRS-2-1-[0-9A-F]{4}-/);
    expect(await combineRecoveryShares([shares[3], shares[1]])).toEqual(secret);
    expect(await combineRecoveryShares([shares[0], '', shares[2], shares[0]])).toEqual(secret);
    await expect(combineRecoveryShares([shares[0]])).rejects.toThrow(/needs 2 distinct/);

    const other = await splitRecoverySecret(generateRecoverySecret(), 4, 2);
    await expect(combineRecoveryShares([shares[0], other[1]])).rejects.toThrow(/different recovery kits/);
  });
});

describe('Stage 4: KEK escrow under the recovery secret', () => {
  it('deriveMasterKekBytes reproduces exactly the KEK from deriveMasterKek', async () => {
    const userId = 'usr-kek-check';
    const viaKey = await deriveMasterKek('Correct Horse 1!', userId);
    const viaBytes = await importMasterKekBytes(await deriveMasterKekBytes('Correct Horse 1!', userId));
    const wrapped = await wrapOwnerKeyWithKek('ab'.repeat(32), viaKey, userId);
    expect(await unwrapOwnerKeyWithKek(wrapped, viaBytes, userId)).toBe('ab'.repeat(32));
  }, 30_000);

  it('recovers the KEK only with the right secret and user', async () => {
    const kek = crypto.getRandomValues(new Uint8Array(32));
    const secret = generateRecoverySecret();
    const sealed = await sealKekForRecovery(kek, secret, 'usr-1');
    expect(sealed).not.toContain(Buffer.from(kek).toString('base64'));
    expect(await openKekWithRecovery(sealed, secret, 'usr-1')).toEqual(kek);
    await expect(openKekWithRecovery(sealed, generateRecoverySecret(), 'usr-1')).rejects.toThrow(/do not match/);
    await expect(openKekWithRecovery(sealed, secret, 'usr-2')).rejects.toThrow(/do not match/);
  });
});
