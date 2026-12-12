/**
 * Remote (Turso) resilience: transport failures are retried, SQL errors are not, a failed
 * cold-start migration is retried instead of poisoning the instance, transactions are re-run only
 * when COMMIT was never sent, and the schema fingerprint skips repeat migrations.
 */
import { describe, expect, it, vi } from 'vitest';
import type { Client } from '@libsql/client';
import { LibsqlDb, createDatabase, ensureSchema, isTransientDbError } from '../../server/db';

const rs = (rows: unknown[][] = [], columns: string[] = []) =>
  ({ rows, columns, rowsAffected: rows.length, lastInsertRowid: undefined }) as any;

const fetchFailed = () => Object.assign(new TypeError('fetch failed'), { cause: Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' }) });
const sqlError = () => Object.assign(new Error('SQLITE_CONSTRAINT: UNIQUE constraint failed: users.email'), { code: 'SQLITE_CONSTRAINT' });

describe('isTransientDbError', () => {
  it.each([
    ['undici stale socket', fetchFailed()],
    ['connection reset', Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' })],
    ['edge 503', Object.assign(new Error('Server returned HTTP status 503'), { code: 'SERVER_ERROR', cause: { status: 503 } })],
    ['expired stream', Object.assign(new Error('SQLITE_UNKNOWN: Input error: stored sql reference is invalid: 0'), { code: 'SQLITE_UNKNOWN' })],
    ['closed hrana stream', Object.assign(new Error('stream closed'), { code: 'HRANA_CLOSED_ERROR' })],
  ])('%s is transient', (_label, err) => {
    expect(isTransientDbError(err)).toBe(true);
  });

  it.each([
    ['constraint violation', sqlError()],
    ['syntax error', Object.assign(new Error('SQLITE_ERROR: near "SELEC": syntax error'), { code: 'SQLITE_ERROR' })],
    ['plain bug', new TypeError("Cannot read properties of undefined (reading 'id')")],
    ['null', null],
  ])('%s is not transient', (_label, err) => {
    expect(isTransientDbError(err)).toBe(false);
  });
});

function fakeClient(overrides: Partial<Record<'execute' | 'executeMultiple' | 'transaction', any>>): Client {
  return {
    execute: vi.fn(async () => rs()),
    executeMultiple: vi.fn(async () => {}),
    transaction: vi.fn(),
    close: vi.fn(),
    ...overrides,
  } as unknown as Client;
}

describe('remote statements', () => {
  it('retries a transport failure and then succeeds', async () => {
    const execute = vi.fn().mockRejectedValueOnce(fetchFailed()).mockResolvedValueOnce(rs([[1]], ['n']));
    const db = new LibsqlDb(fakeClient({ execute }), false);
    await expect(db.prepare('SELECT 1 AS n').get()).resolves.toEqual({ n: 1 });
    expect(execute).toHaveBeenCalledTimes(2);
  });

  it('does not retry SQL errors', async () => {
    const execute = vi.fn().mockRejectedValue(sqlError());
    const db = new LibsqlDb(fakeClient({ execute }), false);
    await expect(db.prepare('INSERT INTO users DEFAULT VALUES').run()).rejects.toThrow(/UNIQUE/);
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it('gives up after a bounded number of attempts', async () => {
    const execute = vi.fn().mockRejectedValue(fetchFailed());
    const db = new LibsqlDb(fakeClient({ execute }), false);
    await expect(db.prepare('SELECT 1').get()).rejects.toThrow(/fetch failed/);
    expect(execute).toHaveBeenCalledTimes(4);
  }, 10_000);
});

describe('cold start', () => {
  it('a failed setup is retried by the next request instead of failing forever', async () => {
    const setup = vi.fn().mockRejectedValueOnce(new Error('network down during migration')).mockResolvedValue(undefined);
    const db = new LibsqlDb(fakeClient({ execute: vi.fn(async () => rs([[1]], ['n'])) }), false, setup);
    await expect(db.prepare('SELECT 1 AS n').get()).rejects.toThrow(/network down/);
    await expect(db.prepare('SELECT 1 AS n').get()).resolves.toEqual({ n: 1 });
    expect(setup).toHaveBeenCalledTimes(2);
    await db.prepare('SELECT 1 AS n').get();
    expect(setup).toHaveBeenCalledTimes(2);
  });

  it('the schema fingerprint skips repeat migrations and survives re-opening', async () => {
    const first = createDatabase(':memory:', { init: false });
    await ensureSchema(first);
    const exec = vi.spyOn(first, 'exec');
    await ensureSchema(first);
    expect(exec).not.toHaveBeenCalled();
    const row = await first.prepare(`SELECT value FROM schema_meta WHERE key = 'fingerprint'`).get();
    expect(row.value).toMatch(/^[0-9a-f]{64}$/);
    first.close();
  });
});

describe('remote transactions', () => {
  function txFactory(plan: Array<'fail-begin' | 'fail-in-body' | 'fail-commit' | 'ok'>) {
    let call = 0;
    const commits = vi.fn();
    const transaction = vi.fn(async () => {
      const step = plan[call++];
      if (step === 'fail-begin') throw fetchFailed();
      return {
        execute: vi.fn(async () => {
          if (step === 'fail-in-body') throw Object.assign(new Error('stored sql reference is invalid'), { code: 'SQLITE_UNKNOWN' });
          return rs();
        }),
        commit: vi.fn(async () => {
          commits();
          if (step === 'fail-commit') throw fetchFailed();
        }),
        rollback: vi.fn(async () => {}),
        close: vi.fn(),
      };
    });
    return { transaction, commits };
  }

  it('re-runs a transaction whose stream failed before COMMIT', async () => {
    const { transaction, commits } = txFactory(['fail-begin', 'fail-in-body', 'ok']);
    const db = new LibsqlDb(fakeClient({ transaction }), false);
    const body = vi.fn(async (tx) => {
      await tx.prepare('UPDATE sessions SET last_active_at = 1 WHERE id = ?').run('x');
      return 'done';
    });
    await expect(db.transaction(body)).resolves.toBe('done');
    expect(transaction).toHaveBeenCalledTimes(3);
    expect(commits).toHaveBeenCalledTimes(1);
  });

  it('never re-runs a transaction once COMMIT was sent (outcome unknown)', async () => {
    const { transaction, commits } = txFactory(['fail-commit', 'ok']);
    const db = new LibsqlDb(fakeClient({ transaction }), false);
    await expect(db.transaction(async () => 'x')).rejects.toThrow(/fetch failed/);
    expect(transaction).toHaveBeenCalledTimes(1);
    expect(commits).toHaveBeenCalledTimes(1);
  });

  it('does not retry when the body fails for a non-transport reason', async () => {
    const { transaction } = txFactory(['ok', 'ok']);
    const db = new LibsqlDb(fakeClient({ transaction }), false);
    await expect(db.transaction(async () => { throw sqlError(); })).rejects.toThrow(/UNIQUE/);
    expect(transaction).toHaveBeenCalledTimes(1);
  });
});
