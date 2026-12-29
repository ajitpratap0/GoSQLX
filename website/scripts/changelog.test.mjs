// Unit tests for the changelog pipeline: CHANGELOG.md splitting (scripts/split-changelog.js)
// and the remark plugins used to render each release page (src/lib/remark-changelog.ts).
// Run with `npm test` (node --test; Node >= 22.18 loads the .ts file via type stripping).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { remark } from 'remark';
import {
  remarkChangelogHeadings,
  remarkChangelogRepoLinks,
  remarkCollectHeadings,
  remarkGithubIssueRefs,
  remarkScrollReveal,
  rewriteRepoLink,
} from '../src/lib/remark-changelog.ts';
import { countChanges, filterQuery, groupByYear, newerThan, parseFilter, releaseName } from '../src/lib/releases.ts';

const require = createRequire(import.meta.url);
const { splitChangelog, slugFor, describe } = require('./split-changelog.js');

const here = path.dirname(fileURLToPath(import.meta.url));
const changelog = readFileSync(path.resolve(here, '../../CHANGELOG.md'), 'utf-8');

/** Release headings counted independently of the splitter's own regex. */
const headingVersions = changelog
  .split(/\r?\n/)
  .filter((l) => l.startsWith('## [') && !/^## \[Unreleased\]/i.test(l))
  .map((l) => l.slice(4, l.indexOf(']')));

test('CHANGELOG.md: one page per release heading, in file order', () => {
  const releases = splitChangelog(changelog);
  assert.ok(headingVersions.length > 0);
  assert.equal(releases.length, headingVersions.length);
  assert.deepEqual(
    releases.map((r) => r.version),
    headingVersions,
  );
  const slugs = new Set(releases.map((r) => slugFor(r.version)));
  assert.equal(slugs.size, releases.length, 'slugs must be unique');
  for (const r of releases) {
    assert.ok(r.body.length > 0, `v${r.version} has an empty body`);
    assert.match(r.date, /^\d{4}-\d{2}-\d{2}$/, `v${r.version} has no date`);
  }
});

test('CHANGELOG.md: no release body contains another H2 or the link footer', () => {
  for (const r of splitChangelog(changelog)) {
    assert.doesNotMatch(r.body, /^## /m, `v${r.version} contains an H2`);
    assert.doesNotMatch(r.body, /^\[[^\]]+\]:\s+https?:/m, `v${r.version} contains link refs`);
    assert.doesNotMatch(r.body, /Version History Summary/);
    // The 0.9.0 -> 1.0.0 upgrade guide lives inside [1.0.0] as H3s (#787).
  }
});

test('CHANGELOG.md: v1.0.0 page keeps the upgrade guide and v1.9.1 exists', () => {
  const rel = splitChangelog(changelog);
  const v100 = rel.find((r) => r.version === '1.0.0');
  assert.ok(v100, 'v1.0.0 missing');
  assert.match(v100.body, /^### Upgrade Guide \(0\.9\.0 to 1\.0\.0\)/m);
  assert.match(v100.body, /^### Breaking Changes in 1\.0\.0/m);
  assert.ok(rel.some((r) => r.version === '1.9.1'), 'v1.9.1 missing');
});

test('splitChangelog: handles every heading variant and drops trailing sections', () => {
  const md = [
    '# Changelog',
    '## [Unreleased]',
    '- pending',
    '## [1.10.4] - 2026-03-14 — Em Dash',
    '- a',
    '## [1.9.0] - 2026-02-28 - Hyphen Subtitle',
    '- b',
    '```',
    '## [9.9.9] not a heading inside a fence',
    '```',
    '## [1.0.2] - 2025-08-23',
    '- c',
    '## [0.8.0] - 2023-12-01 [Pre-release]',
    '- d',
    '---',
    '## Support',
    '- help',
    '[0.8.0]: https://github.com/ajitpratap0/GoSQLX/releases/tag/v0.8.0',
  ].join('\n');
  const releases = splitChangelog(md);
  assert.deepEqual(
    releases.map((r) => [r.version, r.date, r.subtitle]),
    [
      ['1.10.4', '2026-03-14', 'Em Dash'],
      ['1.9.0', '2026-02-28', 'Hyphen Subtitle'],
      ['1.0.2', '2025-08-23', ''],
      ['0.8.0', '2023-12-01', 'Pre-release'],
    ],
  );
  assert.match(releases[1].body, /## \[9\.9\.9\]/);
  assert.equal(releases[3].body, '- d');
});

test('splitChangelog: an unparsable release heading fails loudly', () => {
  assert.throws(() => splitChangelog('## [1.2.3] ??? garbage ]\n- x'), /cannot parse release heading/);
});

async function render(md) {
  const file = await remark().use(remarkChangelogHeadings).use(remarkGithubIssueRefs).process(md);
  return String(file);
}

test('remarkChangelogHeadings: body starts at h2 and never skips a level', async () => {
  const out = await render('### Added\n\n#### Detail\n\n###### Deep\n\n### Fixed\n');
  assert.equal(out, '## Added\n\n### Detail\n\n#### Deep\n\n## Fixed\n');
});

test('remarkGithubIssueRefs: links bare #N, skips code, links and entities', async () => {
  const out = await render('Fixed (#517, PR #44) and `#12`; see [#9](https://x.test) and a#1.\n');
  assert.equal(
    out,
    'Fixed ([#517](https://github.com/ajitpratap0/GoSQLX/issues/517), PR ' +
      '[#44](https://github.com/ajitpratap0/GoSQLX/issues/44)) and `#12`; see [#9](https://x.test) and a#1.\n',
  );
});

test('splitChangelog: un-bulleted [TAG] lines become list items', () => {
  const md = [
    '## [1.9.0] - 2026-02-28 - Tags',
    '### Fixes',
    '[CLI-1/2]   token_count fixed',
    '[SEC-2]     UNION split: A (CRITICAL, +',
    '            NULL padding)',
    '```',
    '[KEEP-1] inside a fence',
    '```',
    '[1.9.0]: https://example.test/v1.9.0',
  ].join('\n');
  const [release] = splitChangelog(md);
  assert.equal(
    release.body,
    [
      '### Fixes',
      '- [CLI-1/2] token_count fixed',
      '- [SEC-2] UNION split: A (CRITICAL, +',
      '            NULL padding)',
      '```',
      '[KEEP-1] inside a fence',
      '```',
    ].join('\n'),
  );
});

test('changelog article links are underlined, not marked by colour alone (WCAG 1.4.1)', () => {
  const page = readFileSync(path.resolve(here, '../src/app/changelog/[slug]/page.tsx'), 'utf-8');
  assert.match(page, /prose-a:underline\b/);
  assert.doesNotMatch(page, /prose-a:no-underline/);
});

/** Orders "X.Y.Z" strings numerically, newest first. */
const byVersionDesc = (a, b) => {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pb[i] - pa[i];
  return 0;
};

test('CHANGELOG.md: release dates never increase as versions decrease', () => {
  const releases = splitChangelog(changelog).sort((a, b) => byVersionDesc(a.version, b.version));
  for (let i = 1; i < releases.length; i++) {
    const newer = releases[i - 1];
    const older = releases[i];
    assert.ok(
      older.date <= newer.date,
      `v${older.version} (${older.date}) is dated after v${newer.version} (${newer.date})`,
    );
  }
});

test('describe: card summaries are whole sentences, never nested bullets or fragments', () => {
  for (const r of splitChangelog(changelog)) {
    const d = describe(r);
    assert.ok(d.length > 0 && d.length <= 160, `v${r.version}: bad length ${d.length}`);
    assert.doesNotMatch(d, /^[-*+]\s/, `v${r.version}: starts with a bullet: ${d}`);
    assert.doesNotMatch(d, /[,;:]$/, `v${r.version}: ends mid-sentence: ${d}`);
    assert.doesNotMatch(d, /\*\*|`/, `v${r.version}: contains Markdown: ${d}`);
  }
});

test('describe: prefers the full lead paragraph, then the subtitle, then a bullet', () => {
  const lead = describe({
    version: '9.0.0',
    subtitle: 'Sub',
    body: 'First line of the lead,\nsecond line ends here.\n\n### Added\n- x',
  });
  assert.equal(lead, 'First line of the lead, second line ends here.');
  const sub = describe({
    version: '9.0.0',
    subtitle: 'MCP Server',
    body: '### New\n- **MCP** server\n  - 7 tools: a, b\n\n### Note\nLater prose,',
  });
  assert.equal(sub, 'MCP Server');
  const bullet = describe({ version: '9.0.0', subtitle: 'Pre-release', body: '- **Initial** `parser`\n- y' });
  assert.equal(bullet, 'Initial parser');
  const long = describe({ version: '9.0.0', subtitle: '', body: 'word '.repeat(60).trim() });
  assert.ok(long.length <= 160 && long.endsWith('…'));
});

test('changelog article tables scroll horizontally instead of being clipped on narrow screens', () => {
  const page = readFileSync(path.resolve(here, '../src/app/changelog/[slug]/page.tsx'), 'utf-8');
  assert.match(page, /\[&_table\]:overflow-x-auto/);
  assert.match(page, /\[&_table\]:block/);
});

test('splitChangelog strips leading emoji from section headings only', () => {
  const md = '## [1.0.0] - 2026-01-01\n\n### ✨ New Features\n- 🚀 keep me\n\n### 🏷️ Tagged\n\n```\n### 🔧 in fence\n```\n';
  const [r] = splitChangelog(md);
  assert.match(r.body, /^### New Features$/m);
  assert.match(r.body, /^### Tagged$/m);
  assert.match(r.body, /- 🚀 keep me/);
  assert.match(r.body, /### 🔧 in fence/);
});

// --- repo-relative links (404s on /changelog/<slug>/) ---

const docRoutes = { 'docs/MCP_GUIDE.md': '/docs/mcp-guide/', 'docs/LSP_GUIDE.md': '/docs/lsp-guide/' };
const repoLinkOpts = { ref: 'v1.18.0', resolveDocRoute: (p) => docRoutes[p] ?? null };
const BLOB = 'https://github.com/ajitpratap0/GoSQLX/blob/v1.18.0';
const TREE = 'https://github.com/ajitpratap0/GoSQLX/tree/v1.18.0';

test('rewriteRepoLink: served docs map to site routes and keep a lower-cased anchor', () => {
  assert.equal(rewriteRepoLink('docs/MCP_GUIDE.md', repoLinkOpts), '/docs/mcp-guide/');
  assert.equal(rewriteRepoLink('./docs/LSP_GUIDE.md#SQL-Dialect', repoLinkOpts), '/docs/lsp-guide/#sql-dialect');
});

test('rewriteRepoLink: other repo files link to GitHub at the release tag, directories to tree', () => {
  assert.equal(rewriteRepoLink('docs/MIGRATION.md', repoLinkOpts), `${BLOB}/docs/MIGRATION.md`);
  assert.equal(rewriteRepoLink('pkg/a/b.go#L10', repoLinkOpts), `${BLOB}/pkg/a/b.go#L10`);
  assert.equal(rewriteRepoLink('docs/x/../MIGRATION.md', repoLinkOpts), `${BLOB}/docs/MIGRATION.md`);
  assert.equal(rewriteRepoLink('pkg/sql/', repoLinkOpts), `${TREE}/pkg/sql/`);
  assert.equal(rewriteRepoLink('pkg/sql', repoLinkOpts), `${TREE}/pkg/sql`);
  assert.equal(rewriteRepoLink('docs/MIGRATION.md'), 'https://github.com/ajitpratap0/GoSQLX/blob/main/docs/MIGRATION.md');
});

test('rewriteRepoLink: absolute, root-relative, anchor and mail links are untouched', () => {
  for (const u of ['https://example.com/a.md', 'mailto:a@b.dev', '/docs/mcp-guide/', '#section', '//cdn.example/x']) {
    assert.equal(rewriteRepoLink(u, repoLinkOpts), u);
  }
  assert.equal(rewriteRepoLink('../../etc/passwd', repoLinkOpts), '../../etc/passwd');
});

async function renderRepoLinks(md) {
  const out = await remark().use(remarkChangelogRepoLinks, repoLinkOpts).process(md);
  return String(out);
}

test('remarkChangelogRepoLinks: rewrites links, images and reference definitions', async () => {
  const out = await renderRepoLinks(
    [
      '[guide](docs/MCP_GUIDE.md#tools) [mig](docs/MIGRATION.md) [ext](https://x.dev/a.md) [top](#top)',
      '',
      '![shot](docs/img/a.png)',
      '',
      '[see][ref] and [dir][d]',
      '',
      '[ref]: docs/LSP_GUIDE.md#sql-dialect',
      '[d]: cmd/gosqlx/',
    ].join('\n'),
  );
  assert.match(out, /\]\(\/docs\/mcp-guide\/#tools\)/);
  assert.ok(out.includes(`](${BLOB}/docs/MIGRATION.md)`));
  assert.ok(out.includes('](https://x.dev/a.md)') && out.includes('](#top)'));
  assert.ok(out.includes('](https://raw.githubusercontent.com/ajitpratap0/GoSQLX/v1.18.0/docs/img/a.png)'));
  assert.match(out, /\[ref\]: \/docs\/lsp-guide\/#sql-dialect/);
  assert.ok(out.includes(`[d]: ${TREE}/cmd/gosqlx/`));
});

test('CHANGELOG.md: no release body keeps a repo-relative link after rewriting', async () => {
  for (const r of splitChangelog(changelog)) {
    const out = await renderRepoLinks(r.body);
    const bad = [...out.matchAll(/\]\(<?([^)\s>]+)/g)]
      .map((m) => m[1])
      .filter((u) => !/^([a-z][a-z0-9+.-]*:|\/|#)/i.test(u));
    assert.deepEqual(bad, [], `v${r.version} still has repo-relative links`);
  }
});

// --- changelog index: counts, filters and headings ---

test('remarkCollectHeadings: rendered levels, unique ids, h2 and h3 only', async () => {
  const headings = [];
  await remark()
    .use(remarkChangelogHeadings)
    .use(remarkCollectHeadings, headings)
    .process('### Added\n\n#### The `ast` package\n\n##### Deep\n\n### Added\n');
  assert.deepEqual(headings, [
    { id: 'added', text: 'Added', level: 2 },
    { id: 'the-ast-package', text: 'The ast package', level: 3 },
    { id: 'added-1', text: 'Added', level: 2 },
  ]);
});

test('remarkScrollReveal: every block moves, and headings stay put as link targets', async () => {
  const tree = await remark()
    .use(remarkScrollReveal)
    .run(remark().parse('Intro\n\n### Added\n\n- a\n  - nested\n- b\n\n```\ncode\n```\n'));
  const names = (node) => node.data?.hProperties?.className;
  const [intro, heading, list, code] = tree.children;
  assert.deepEqual(names(intro), ['leaves']);
  assert.equal(names(heading), undefined);
  assert.deepEqual(names(heading.children[0]), ['reveal', 'inline-block']);
  assert.deepEqual(list.children.map(names), [['reveal'], ['reveal']]);
  assert.equal(names(list.children[0].children[1].children[0]), undefined);
  assert.equal(code.data.hName, 'div');
  assert.equal(code.children[0].type, 'code');
});

test('countChanges: top-level items per kind, ignoring nested items, fences and other sections', () => {
  const body = [
    '### Breaking Changes',
    '- a',
    '  - nested',
    '### Added - Parser (PR #1)',
    '- b',
    '#### Sub-section',
    '- c',
    '```',
    '- not an item',
    '```',
    '### Goals Achieved',
    '- d',
    '### Bug Fixes',
    '* e',
  ].join('\n');
  assert.deepEqual(countChanges(body), { breaking: 1, added: 2, fixed: 1 });
});

test('releaseName: drops the version prefix', () => {
  assert.equal(releaseName('v1.18.2 — SQL Server Fixes & Go 1.26.12'), 'SQL Server Fixes & Go 1.26.12');
  assert.equal(releaseName('v1.0.2'), '');
});

test('changelog filters: read from the URL, ignore unknown values, keep newer releases', () => {
  const releases = [
    { slug: 'v2-0-0', date: '2026-02-01' },
    { slug: 'v1-1-0', date: '2026-01-01' },
    { slug: 'v1-0-0', date: '2025-12-01' },
  ];
  assert.deepEqual(parseFilter('?since=v1-1-0&changes=fixed', releases), { since: 'v1-1-0', kind: 'fixed' });
  assert.deepEqual(parseFilter('?since=v9&changes=x', releases), { since: undefined, kind: undefined });
  assert.equal(filterQuery({ since: 'v1-1-0', kind: 'fixed' }), '?since=v1-1-0&changes=fixed');
  assert.equal(filterQuery({}), '');
  assert.deepEqual(newerThan(releases, 'v1-0-0').map((r) => r.slug), ['v2-0-0', 'v1-1-0']);
  assert.deepEqual(newerThan(releases, 'v2-0-0'), []);
  assert.equal(newerThan(releases), releases);
  assert.equal(newerThan(releases, 'v9-9-9'), releases);
  assert.deepEqual(groupByYear(releases).map((g) => [g.year, g.releases.length]), [['2026', 2], ['2025', 1]]);
});

test('changelog index: release notes never reach the client list (they made the page 594 KB)', () => {
  const blog = readFileSync(path.resolve(here, '../src/lib/blog.ts'), 'utf-8');
  const summaries = blog.slice(blog.indexOf('export function getReleaseSummaries'));
  assert.match(summaries, /return \{ slug, version, date, name, summary: [^}]*changes: countChanges\(content\) \};/);
});
