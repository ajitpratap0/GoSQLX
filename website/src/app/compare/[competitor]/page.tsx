import type { Metadata } from 'next';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import { pageMeta } from '@/lib/seo';
import { JsonLd } from '@/components/JsonLd';
import { FadeIn } from '@/components/ui/FadeIn';
import { Button } from '@/components/ui/Button';
import { SectionHeading } from '@/components/home/SectionHeading';
import { PROJECT } from '@/data/metrics';
import { COMPETITOR_RUN, competitorResult } from '@/data/competitor-metrics';
import { COMPETITOR_PAGES, getCompetitorPage } from '../competitors';
import { SpeedTable } from './SpeedTable';

export const dynamicParams = false;

export function generateStaticParams() {
  return COMPETITOR_PAGES.map((c) => ({ competitor: c.slug }));
}

type Props = { params: Promise<{ competitor: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { competitor } = await params;
  const page = getCompetitorPage(competitor);
  if (!page) return {};
  return pageMeta({
    title: `${page.short} alternative for Go: GoSQLX compared`,
    description: page.description,
    path: `/compare/${page.slug}/`,
    absolute: true,
  });
}

/** Median ns/op, or null when the parser rejects the query. */
function median(queryId: string, parserId: string): number | null {
  const result = competitorResult(queryId, parserId);
  return result?.supported ? result.nsPerOp : null;
}

export default async function CompetitorComparePage({ params }: Props) {
  const { competitor } = await params;
  const page = getCompetitorPage(competitor);
  if (!page) notFound();

  const run = COMPETITOR_RUN;
  const measuredOn = run.generatedAt.slice(0, 10);
  const them = page.parserId ? run.parsers.find((p) => p.id === page.parserId) : undefined;
  const rows = them
    ? run.queries.map((q) => ({
        id: q.id,
        query: q.name,
        gosqlx: median(q.id, 'gosqlx'),
        other: median(q.id, them.id),
      }))
    : [];

  const url = `https://gosqlx.dev/compare/${page.slug}/`;
  const structuredData = {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'WebPage',
        '@id': `${url}#webpage`,
        url,
        name: `${page.short} alternative for Go: GoSQLX compared`,
        description: page.description,
        isPartOf: { '@id': 'https://gosqlx.dev/#website' },
      },
      {
        '@type': 'BreadcrumbList',
        itemListElement: [
          { '@type': 'ListItem', position: 1, name: 'Home', item: 'https://gosqlx.dev/' },
          { '@type': 'ListItem', position: 2, name: 'Compare', item: 'https://gosqlx.dev/compare/' },
          { '@type': 'ListItem', position: 3, name: page.short, item: url },
        ],
      },
    ],
  };

  const link = 'text-accent underline underline-offset-2';
  const term = 'text-sm font-medium text-fg';
  const detail = 'mt-1 text-sm leading-6 text-fg-muted';

  return (
    <div className="min-h-screen">
      <JsonLd data={structuredData} />
      <section className="home-width pb-12 pt-10 sm:pt-16">
        <p className="text-sm text-fg-muted">
          <Link href="/compare/" className={link}>
            Compare
          </Link>{' '}
          / {page.short}
        </p>
        <h1 className="mt-4 max-w-4xl text-4xl font-bold tracking-tight text-fg text-balance sm:text-5xl">
          {page.short} alternative: GoSQLX compared
        </h1>
        <p className="mt-5 max-w-2xl text-base text-fg-muted text-pretty sm:text-lg">{page.summary}</p>

        <dl className="mt-10 grid gap-x-10 gap-y-6 border-t border-border pt-6 sm:grid-cols-2 lg:grid-cols-4">
          {page.facts.map((f) => (
            <div key={f.label}>
              <dt className={term}>{f.label}</dt>
              <dd className={detail}>{f.value}</dd>
            </div>
          ))}
          <div>
            <dt className={term}>Source</dt>
            <dd className={`${detail} break-words`}>
              <a href={page.repo} className={link} rel="noopener noreferrer">
                {page.repo.replace('https://', '')}
              </a>
            </dd>
          </div>
          {page.maintenance && (
            <div className="sm:col-span-2">
              <dt className={term}>Maintenance</dt>
              <dd className={detail}>
                {page.maintenance.before}
                <a href={page.maintenance.href} className={link} rel="noopener noreferrer">
                  {page.maintenance.linkText}
                </a>
                {page.maintenance.after}
              </dd>
            </div>
          )}
        </dl>
      </section>

      <section aria-label="Which one to pick" className="home-section">
        <div className="home-width grid gap-12 md:grid-cols-2 lg:gap-16">
          {[
            { title: `Pick ${page.short} when`, reasons: page.pickThem },
            { title: 'Pick GoSQLX when', reasons: page.pickGoSQLX },
          ].map(({ title, reasons }) => (
            <div key={title}>
              <h2 className="text-2xl font-bold text-fg">{title}</h2>
              <ul className="mt-5 border-t border-border">
                {reasons.map((t) => (
                  <li key={t} className="border-b border-border">
                    <FadeIn className="py-4 text-base leading-7 text-fg-muted text-pretty">{t}</FadeIn>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </section>

      {them && (
        <section aria-labelledby="speed-heading" className="home-section">
          <div className="home-width grid gap-10 lg:grid-cols-[20rem_1fr] lg:gap-16">
            <div className="lg:sticky lg:top-28 lg:self-start">
              <SectionHeading id="speed-heading" title="Parse speed, measured" />
              <p className="mt-4 text-sm leading-6 text-fg-muted">
                End-to-end stage (SQL text to AST) &middot; {run.hardware.cpu} ({run.hardware.goos}/
                {run.hardware.goarch}) &middot; {run.goVersion} &middot; {run.method.statistic} of{' '}
                {run.method.count} runs &middot; measured {measuredOn} &middot; {them.name}{' '}
                <code className="font-mono break-words">{them.version}</code>.
              </p>
              <p className="mt-3 text-sm leading-6 text-fg-muted">
                Lower is faster. Each pair of bars has its own scale, so compare bars within a query, not across queries.
              </p>
            </div>
            <div className="min-w-0">
              <SpeedTable rows={rows} other={them.name} />
              <p className="mt-6 max-w-3xl text-sm leading-6 text-fg-muted">
                <strong className="text-fg">Read with care.</strong> {run.caveat} Results vary by query,
                so check the rows that resemble your workload.
              </p>
              <p className="mt-3 max-w-3xl text-sm leading-6 text-fg-muted">
                Full table, methodology and reproduce steps:{' '}
                <Link href="/benchmarks/#competitors" className={link}>
                  competitor benchmarks
                </Link>
                . Source: <code className="font-mono break-words">benchmarks/compare/results/latest.json</code>, commit{' '}
                <code className="font-mono">{run.commit.slice(0, 7)}</code>.
              </p>
            </div>
          </div>
        </section>
      )}

      <section aria-labelledby="offers-heading" className="home-section">
        <div className="home-width grid gap-8 lg:grid-cols-2 lg:gap-16">
          <SectionHeading id="offers-heading" title="What GoSQLX offers">
            Pure Go with no CGo, {PROJECT.dialectCount} dialects, {PROJECT.lintRuleCount} built-in lint rules,
            a formatter, a SQL injection scanner, an LSP server and an MCP server. Requires {PROJECT.minGo}.
          </SectionHeading>
          <div className="min-w-0 lg:self-end">
            <div className="flex flex-wrap gap-3">
              <Button href="/docs/getting-started">Try GoSQLX</Button>
              <Button href="/compare" variant="ghost">Full feature matrix</Button>
            </div>
            {page.migrationDoc && (
              <p className="mt-4 text-sm text-fg-muted">
                Moving over?{' '}
                <Link href={`/docs/${page.migrationDoc.slug}/`} className={link}>
                  {page.migrationDoc.label}
                </Link>
                .
              </p>
            )}
          </div>
        </div>
      </section>

      <nav aria-label="Other comparisons" className="home-section">
        <div className="home-width">
          <h2 className="text-2xl font-bold text-fg">Other comparisons</h2>
          <ul className="mt-5 grid gap-x-10 border-t border-border sm:grid-cols-2">
            {COMPETITOR_PAGES.filter((c) => c.slug !== page.slug).map((c) => (
              <li key={c.slug} className="border-b border-border">
                <Link href={`/compare/${c.slug}/`} className="link-arrow flex min-h-14 items-center justify-between font-medium text-fg">
                  GoSQLX vs {c.short}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </nav>
    </div>
  );
}
