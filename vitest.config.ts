import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    globals: true,
    include: ['tests/**/*.{test,spec}.ts'],
    // Never touch ./data (the real dev/Docker database); see tests/setup/isolatedStorage.ts.
    setupFiles: ['tests/setup/isolatedStorage.ts'],
    // Integration tests run real password hashing (Argon2id, PBKDF2) against a live server; with
    // every file running in parallel, CPU contention can push a 2-3 s test past the 5 s default.
    testTimeout: 20_000,
  },
});
