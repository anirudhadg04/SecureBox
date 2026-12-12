/**
 * Runs Argon2id off the main thread. The derivation is deliberately slow and memory-hard (about a
 * second on a phone); on the main thread it freezes scrolling, typing and spinners while it runs.
 */
import { argon2id } from 'hash-wasm';

export interface Argon2Request {
  id: number;
  password: string;
  salt: Uint8Array;
  parallelism: number;
  iterations: number;
  memorySize: number;
}

// The project's lib is DOM, not WebWorker: describe just the worker API used here.
const scope = self as unknown as {
  onmessage: ((e: MessageEvent<Argon2Request>) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
};

scope.onmessage = async (e) => {
  const { id, ...params } = e.data;
  try {
    const root = await argon2id({ ...params, hashLength: 32, outputType: 'binary' });
    scope.postMessage({ id, root }, [root.buffer]);
  } catch (err) {
    scope.postMessage({ id, error: err instanceof Error ? err.message : 'Argon2 failed' });
  }
};
