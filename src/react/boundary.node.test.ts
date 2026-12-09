import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'tsup';
import { describe, expect, it } from 'vitest';
import tsupConfig from '../../tsup.config';

const srcRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const packageRoot = resolve(srcRoot, '..');
const reactEntry = join(srcRoot, 'react', 'index.tsx');
const primitivesEntry = join(srcRoot, 'react', 'primitives.tsx');
const serverOnlyModules = ['handler.ts', 'jwks.ts', 'oidc.ts', 'session.ts', 'crypto.ts'];

const staticImport = /(?:^|\n)\s*(?:import|export)\s+(?:[^'";]*?\sfrom\s+)?['"]([^'"]+)['"]/g;
const dynamicImport = /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g;

function specifiersOf(source: string): string[] {
  return [...source.matchAll(staticImport), ...source.matchAll(dynamicImport)].map(
    (match) => match[1]!,
  );
}

function resolveRelative(fromFile: string, specifier: string): string {
  const base = resolve(dirname(fromFile), specifier);
  const candidates = [
    base,
    `${base}.ts`,
    `${base}.tsx`,
    `${base}.json`,
    join(base, 'index.ts'),
    join(base, 'index.tsx'),
  ];
  const found = candidates.find(
    (candidate) => /\.(tsx?|json)$/.test(candidate) && existsSync(candidate),
  );
  if (!found) {
    throw new Error(`cannot resolve ${specifier} from ${relative(srcRoot, fromFile)}`);
  }
  return found;
}

function moduleGraph(entry: string): { files: string[]; packages: string[] } {
  const files = new Set<string>();
  const packages = new Set<string>();
  const pending = [entry];
  while (pending.length > 0) {
    const file = pending.pop()!;
    if (files.has(file)) {
      continue;
    }
    files.add(file);
    if (file.endsWith('.json')) {
      continue;
    }
    for (const specifier of specifiersOf(readFileSync(file, 'utf8'))) {
      if (specifier.startsWith('.')) {
        pending.push(resolveRelative(file, specifier));
      } else {
        packages.add(specifier);
      }
    }
  }
  return {
    files: [...files].map((file) => relative(srcRoot, file)).sort(),
    packages: [...packages].sort(),
  };
}

describe('@melara/auth React entry browser boundary', () => {
  it('imports nothing from the server handler graph and only react from packages', () => {
    for (const entry of [reactEntry, primitivesEntry]) {
      const graph = moduleGraph(entry);
      expect(graph.files.filter((file) => serverOnlyModules.includes(file))).toEqual([]);
      expect(graph.packages).toEqual(['react']);
    }
  });

  it('starts the source and the built react entries with the use client directive', async () => {
    expect(readFileSync(reactEntry, 'utf8')).toMatch(/^(["'])use client\1;/);
    expect(readFileSync(primitivesEntry, 'utf8')).toMatch(/^(["'])use client\1;/);

    const configs = Array.isArray(tsupConfig) ? tsupConfig : [];
    const reactConfig = configs.find(
      (config) => Array.isArray(config.entry) && config.entry.includes('src/react/index.tsx'),
    );
    expect(reactConfig).toBeDefined();

    const primitivesConfig = configs.find(
      (config) =>
        config.entry &&
        !Array.isArray(config.entry) &&
        config.entry.index === 'src/react/primitives.tsx',
    );
    expect(primitivesConfig).toBeDefined();

    const outDir = join(packageRoot, 'node_modules', '.cache', 'melara-auth-react-build');
    await build({
      ...reactConfig,
      entry: [reactEntry],
      outDir,
      clean: true,
      dts: false,
      sourcemap: false,
      silent: true,
      config: false,
    });
    const built = readFileSync(join(outDir, 'index.js'), 'utf8');
    expect(built).toMatch(/^(["'])use client\1;/);
    expect(built).not.toContain('code_challenge');

    const primitivesOutDir = join(
      packageRoot,
      'node_modules',
      '.cache',
      'melara-auth-primitives-build',
    );
    await build({
      ...primitivesConfig,
      entry: { index: primitivesEntry },
      outDir: primitivesOutDir,
      clean: true,
      dts: false,
      sourcemap: false,
      silent: true,
      config: false,
    });
    const builtPrimitives = readFileSync(join(primitivesOutDir, 'index.js'), 'utf8');
    expect(builtPrimitives).toMatch(/^(["'])use client\1;/);
    expect(builtPrimitives).not.toContain('code_challenge');
  }, 60_000);
});
