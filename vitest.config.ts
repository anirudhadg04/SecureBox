import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    globals: true,
    include: ['tests/**/*.{test,spec}.ts'],
    // Never touch ./data (the real dev/Docker database); see tests/setup/isolatedStorage.ts.
    setupFiles: ['tests/setup/isolatedStorage.ts'],
  },
});
