import { defineConfig, type Options } from 'tsup';

const shared: Omit<Options, 'entry' | 'outDir'> = {
  format: ['esm'],
  dts: true,
  sourcemap: true,
  splitting: false,
  external: ['hono', 'react', 'react-dom', 'react/jsx-runtime', 'react/jsx-dev-runtime'],
  esbuildOptions(options) {
    options.minifyWhitespace = true;
    options.sourcesContent = false;
  },
};

export default defineConfig([
  {
    ...shared,
    entry: ['src/index.ts'],
    outDir: 'dist',
  },
  {
    ...shared,
    entry: ['src/hono/index.ts'],
    outDir: 'dist/hono',
  },
  {
    ...shared,
    entry: ['src/next/index.ts'],
    outDir: 'dist/next',
  },
  {
    ...shared,
    entry: ['src/react/index.tsx'],
    outDir: 'dist/react',
  },
  {
    ...shared,
    entry: { index: 'src/react/primitives.tsx' },
    outDir: 'dist/react/primitives',
  },
  {
    ...shared,
    entry: ['src/better-auth/index.ts'],
    outDir: 'dist/better-auth',
  },
]);
