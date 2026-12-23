import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const serverDir = join(repoRoot, 'packages/server');

function collectFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    const fullPath = join(dir, entry);
    if (statSync(fullPath).isDirectory()) {
      results.push(...collectFiles(fullPath));
    } else {
      results.push(fullPath);
    }
  }
  return results;
}

describe('ADR-0006 boundary: vendor server never depends on Azure SDKs or KeyAccessService', () => {
  it('packages/server/package.json has zero @azure/* or @zerotrust/kms-proxy dependencies', () => {
    const pkg = JSON.parse(readFileSync(join(serverDir, 'package.json'), 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
    };

    const allDeps = [
      ...Object.keys(pkg.dependencies ?? {}),
      ...Object.keys(pkg.devDependencies ?? {}),
      ...Object.keys(pkg.peerDependencies ?? {}),
    ];

    const forbidden = allDeps.filter(
      (dep) => dep.startsWith('@azure/') || dep === '@zerotrust/kms-proxy',
    );
    expect(forbidden).toEqual([]);
  });

  it('packages/server/src contains zero imports from @azure/* or @zerotrust/kms-proxy', () => {
    const srcFiles = collectFiles(join(serverDir, 'src')).filter((f) => f.endsWith('.ts'));
    expect(srcFiles.length).toBeGreaterThan(0);

    const violations: string[] = [];
    const forbiddenImportPattern =
      /(?:from\s+['"]|import\s*\(\s*['"]|require\s*\(\s*['"])(?:@azure\/|@zerotrust\/kms-proxy)/;

    for (const file of srcFiles) {
      const content = readFileSync(file, 'utf8');
      if (forbiddenImportPattern.test(content)) {
        violations.push(file);
      }
    }

    expect(violations).toEqual([]);
  });
});
