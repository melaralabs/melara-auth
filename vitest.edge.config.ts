import '@edge-runtime/vm';
import tsconfigPaths from 'vite-tsconfig-paths';
import { configDefaults, defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [tsconfigPaths()],
  test: {
    environment: 'edge-runtime',
    globals: true,
    include: ['./src/**/*.test.ts', './src/**/*.test.tsx'],
    exclude: [...configDefaults.exclude, './src/**/*.node.test.ts', './src/**/*.node.test.tsx'],
  },
});
