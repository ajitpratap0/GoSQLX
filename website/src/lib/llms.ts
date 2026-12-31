import { DOCS_SIDEBAR } from '@/lib/constants';
import { getAllDocs, type Doc } from '@/lib/docs';
import { PROJECT, QA_CORPUS, BENCH_ENV, PARSE_BENCHMARKS, opsPerSec, formatOps } from '@/data/metrics';
import { SITE_URL } from '@/lib/site';
import { articleUrl, getAllArticles } from '@/lib/articles';

export { SITE_URL };

const REPO = 'https://github.com/ajitpratap0/GoSQLX';

export const TEXT_HEADERS = {
  'Content-Type': 'text/plain; charset=utf-8',
} as const;

const simple = PARSE_BENCHMARKS[0];

/** Summary block shared by llms.txt and llms-full.txt. Numbers come from src/data/metrics.ts. */
function header(): string[] {
  return [
    '# GoSQLX',
    '',
    '> High-performance SQL parsing SDK for Go: zero-copy tokenizer, recursive-descent parser, AST, formatter, linter and security scanner. Multi-dialect and race-free.',
    '',
    `GoSQLX is a production-ready SQL parsing library for Go with zero-copy tokenization, recursive-descent parsing and AST generation backed by object pooling. It supports ${PROJECT.dialectCount} dialects with dedicated grammar (PostgreSQL, MySQL, MariaDB, SQL Server, Oracle, SQLite, Snowflake, ClickHouse, DuckDB); the \`--dialect\` flag also accepts \`generic\`, \`bigquery\` and \`redshift\`, which use the generic keyword set. Redshift adds capability-gated grammar (\`ILIKE\`, \`SELECT TOP n\`, \`PIVOT\`/\`UNPIVOT\`); BigQuery adds its own string, comment and parameter lexing and common Standard SQL forms such as array literals and subscripts, \`STRUCT\`, \`UNNEST ... WITH OFFSET\` and \`SAFE_CAST\`. It ships a CLI (\`gosqlx\`) for validation, formatting, linting, transpilation and security analysis. Apache-2.0 licensed. Requires ${PROJECT.minGo}.`,
    '',
    `Current stable version: ${PROJECT.version}`,
    `Website: ${SITE_URL}`,
    `Interactive Playground: ${SITE_URL}/playground/`,
    '',
    '## Key facts',
    '',
    `- SQL dialects: ${PROJECT.dialectCount}`,
    `- Built-in linter rules: ${PROJECT.lintRuleCount} (L001-L030)`,
    `- MCP server tools: ${PROJECT.mcpToolCount}`,
    `- SQL-99 compliance: ${PROJECT.sql99} (estimated)`,
    `- QA corpus (${QA_CORPUS.release}): Snowflake ${QA_CORPUS.snowflake.pass}/${QA_CORPUS.snowflake.total}, ClickHouse ${QA_CORPUS.clickhouse.pass}/${QA_CORPUS.clickhouse.total}`,
    `- Performance: ~${simple.nsPerOp} ns/op (~${formatOps(opsPerSec(simple.nsPerOp))} ops/sec) for a simple SELECT (${BENCH_ENV.stage}) on ${BENCH_ENV.hardware}, ${BENCH_ENV.goVersion}. This is the parse stage only (pre-tokenized input), not tokenize or end-to-end. Source: ${BENCH_ENV.source}.`,
    '',
  ];
}

/** Index of the documentation, grouped by sidebar category. */
export function buildLlmsTxt(): string {
  const lines = header();
  lines.push('## Documentation', '');
  for (const category of DOCS_SIDEBAR) {
    lines.push(`### ${category.category}`, '');
    for (const item of category.items) {
      lines.push(`- [${item.label}](${SITE_URL}/docs/${item.slug}/): ${item.description}`);
    }
    lines.push('');
  }
  const articles = getAllArticles();
  if (articles.length > 0) {
    lines.push('## Blog', '');
    for (const article of articles) {
      lines.push(`- [${article.title}](${articleUrl(article.slug)}): ${article.description}`);
    }
    lines.push('');
  }
  lines.push(
    '## Optional',
    '',
    `- [Full documentation in one file](${SITE_URL}/llms-full.txt): Every docs page as plain text`,
    `- Raw markdown of any docs page: append \`.md\` to its URL, e.g. ${SITE_URL}/docs/getting-started.md`,
    `- Raw markdown of any blog article: append \`.md\` to its URL without the trailing slash`,
    `- [Blog feed](${SITE_URL}/blog/rss.xml): RSS 2.0`,
    `- [Changelog](${SITE_URL}/changelog/): Release notes for every version`,
    `- [Changelog feed](${SITE_URL}/changelog/feed.xml): RSS 2.0`,
    `- [Source code](${REPO}): GitHub repository`,
    '- [Go package docs](https://pkg.go.dev/github.com/ajitpratap0/GoSQLX/pkg/gosqlx): pkg.go.dev reference',
    ''
  );
  return lines.join('\n');
}

export const MARKDOWN_HEADERS = {
  'Content-Type': 'text/markdown; charset=utf-8',
} as const;

/** Path of the raw-markdown alternate of a docs page. No trailing slash: the path has an extension. */
export function docMarkdownPath(slug: string): string {
  return `/docs/${slug}.md`;
}

/** One docs page as standalone markdown: title, canonical source URL, then the body. */
export function buildDocMarkdown(doc: Doc): string {
  return [
    `# ${doc.title}`,
    '',
    `Source: ${SITE_URL}/docs/${doc.slug}/`,
    '',
    doc.content.replace(/^\s*#\s+.+\n+/, '').trim(),
    '',
  ].join('\n');
}

/** Index summary followed by the full markdown of every docs page. */
export function buildLlmsFullTxt(): string {
  const parts = [header().join('\n')];
  for (const doc of getAllDocs()) {
    parts.push(['---', '', buildDocMarkdown(doc)].join('\n'));
  }
  return parts.join('\n');
}
