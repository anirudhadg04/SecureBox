/**
 * Recent Node versions define their own localStorage/sessionStorage globals (undefined without
 * --localstorage-file), which shadow jsdom's. Browsers always have them; give tests an in-memory
 * equivalent. Import for its side effect.
 */
function memoryStorage(): Storage {
  const m = new Map<string, string>();
  return {
    get length() {
      return m.size;
    },
    clear: () => m.clear(),
    getItem: (k) => (m.has(k) ? m.get(k)! : null),
    key: (i) => [...m.keys()][i] ?? null,
    removeItem: (k) => void m.delete(k),
    setItem: (k, v) => void m.set(k, String(v)),
  };
}

for (const name of ['localStorage', 'sessionStorage'] as const) {
  if (!globalThis[name]) Object.defineProperty(globalThis, name, { value: memoryStorage(), configurable: true });
}

export {};
