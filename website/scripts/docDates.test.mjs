import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';

// Node strips the types itself; only the bundler's import paths need help.
const src = new URL('../src/', import.meta.url).href;
const hooks = registerHooks({
  resolve(specifier, context, nextResolve) {
    if (context.parentURL?.startsWith(src)) {
      if (specifier.startsWith('@/')) return nextResolve(`${src}${specifier.slice(2)}.ts`, context);
      if (specifier.startsWith('./')) return nextResolve(`${specifier}.ts`, context);
    }
    return nextResolve(specifier, context);
  },
});
const { DOCS_SIDEBAR } = await import('../src/lib/constants.ts');
const sidebarFiles = DOCS_SIDEBAR.flatMap((category) => category.items.map((item) => item.file));

// docs.ts reads ../docs from the working directory, so give it a small repository
// with a known history. CI checkouts are shallow and have no dates.
const repo = mkdtempSync(path.join(tmpdir(), 'doc-dates-'));
const cwd = process.cwd();
after(() => {
  hooks.deregister();
  process.chdir(cwd);
  rmSync(repo, { recursive: true, force: true });
});
process.chdir(repo);
mkdirSync('docs');
mkdirSync('website');
// One commit with every file, made without a work tree (see git-fast-import).
const files = ['README.md', 'docs/NOT_LISTED.md', ...sidebarFiles.map((file) => `docs/${file}`)];
execFileSync('git', ['init', '--quiet', '--initial-branch=main']);
execFileSync('git', ['fast-import', '--quiet'], {
  input: [
    'commit refs/heads/main',
    `committer Test <test@example.com> ${Date.parse('2026-01-02T03:04:05Z') / 1000} +0000`,
    'data 0',
    ...files.map((file) => `M 100644 inline ${file}\ndata 0`),
    '',
  ].join('\n'),
});
process.chdir('website');
const { getDocLastUpdated } = await import('../src/lib/docs.ts');

test('every sidebar file has a date', () => {
  assert.ok(sidebarFiles.length > 0);
  for (const file of sidebarFiles) {
    assert.equal(new Date(getDocLastUpdated(file)).toISOString(), '2026-01-02T03:04:05.000Z', file);
  }
});

test('files outside the sidebar have no date', () => {
  for (const file of ['../README.md', 'api/../../README.md', path.join(repo, 'README.md'), 'NOT_LISTED.md', '.', '']) {
    assert.equal(getDocLastUpdated(file), undefined, file);
  }
});
