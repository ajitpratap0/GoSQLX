import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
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
for (const file of ['website/x', 'README.md', 'docs/NOT_LISTED.md', ...sidebarFiles.map((f) => `docs/${f}`)]) {
  mkdirSync(path.dirname(path.join(repo, file)), { recursive: true });
  writeFileSync(path.join(repo, file), '# Page\n');
}
const date = '2026-01-02T03:04:05+00:00';
const git = (...args) => execFileSync('git', args, {
  cwd: repo,
  stdio: 'ignore',
  env: { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date },
});
git('init');
git('add', '.');
git('-c', 'user.name=test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false', 'commit', '-m', 'docs');
process.chdir(path.join(repo, 'website'));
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
