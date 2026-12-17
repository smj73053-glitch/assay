import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['server/tests/**/*.test.ts'],
    testTimeout: 240000,
    hookTimeout: 60000,
    pool: 'forks',
    fileParallelism: false,
  },
});
