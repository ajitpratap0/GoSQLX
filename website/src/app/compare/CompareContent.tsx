import Link from 'next/link';
import { Button } from '@/components/ui/Button';
import { SectionHeading } from '@/components/home/SectionHeading';
import { ReproduceSnippet } from '@/components/home/ReproduceSnippet';
import { COMPETITOR_PAGES } from './competitors';
import { FEATURE_GROUPS, LIBRARIES } from './features';
import { NOT_ASSESSED } from './matrix';
import { FeatureMatrix } from './FeatureMatrix';
import './compare.css';

// Build-time guard: every per-competitor page must have a column in this table.
for (const page of COMPETITOR_PAGES) {
  if (!LIBRARIES.some((lib) => lib.slug === page.slug)) {
    throw new Error(`Compare table has no column for competitor page "${page.slug}"`);
  }
}

// The same for the values: one for GoSQLX and one per library in every row.
for (const row of FEATURE_GROUPS.flatMap((group) => group.rows)) {
  if (row.values.length !== LIBRARIES.length + 1) {
    throw new Error(`Compare table row "${row.feature}" does not have a value for every library`);
  }
}

export function CompareContent() {
  return (
    <>
      <section className="leaves home-width pb-8 pt-10 sm:pt-14">
        <h1 className="text-display font-bold text-fg text-balance" style={{ letterSpacing: '-0.035em' }}>
          GoSQLX vs The Competition
        </h1>
        <p className="mt-5 max-w-2xl text-base text-fg-muted text-pretty sm:text-lg">
          See how GoSQLX compares to other SQL parsing libraries and tools. Choose one to line it up next to GoSQLX.
        </p>
      </section>

      <section aria-label="Feature comparison" className="home-width pb-[clamp(3.5rem,6vw,5rem)]">
        <FeatureMatrix gosqlx="GoSQLX" libraries={LIBRARIES} groups={FEATURE_GROUPS} />
        <p className="reveal mt-3 max-w-3xl text-xs leading-5 text-fg-subtle">
          {NOT_ASSESSED} means not assessed for that tool. SQLFluff is a Python linter and formatter, not a Go parser,
          so it is listed for feature context only and has no benchmark figures.
        </p>
      </section>

      {/* Per-competitor alternative pages (#675) */}
      <section aria-labelledby="detail-heading" className="home-section">
        <div className="home-width grid gap-10 lg:grid-cols-[18rem_1fr] lg:gap-16">
          <div className="lg:sticky lg:top-28 lg:self-start">
            <SectionHeading id="detail-heading" title="Compare one library in detail" />
            {/* Performance comparison lives on /benchmarks/, fed by the harness JSON (#673) */}
            <p className="reveal mt-4 text-sm leading-6 text-fg-muted">
              For measured, reproducible performance numbers against pg_query_go, Vitess, TiDB and
              xwb1989/sqlparser, with hardware, Go version and pinned library versions, see the{' '}
              <Link href="/benchmarks/#competitors" className="text-accent underline underline-offset-2">
                competitor benchmarks
              </Link>
              .
            </p>
          </div>
          <ul className="border-t border-border">
            {COMPETITOR_PAGES.map((c) => (
              <li key={c.slug} className="reveal border-b border-border">
                  <Link
                    href={`/compare/${c.slug}/`}
                    className="row-link grid grid-cols-[1fr_1.25rem] items-start gap-x-4 gap-y-1 py-5 sm:grid-cols-[17.5rem_1fr_1.25rem]"
                  >
                    <h3 className="text-base font-semibold text-fg">GoSQLX vs {c.short}</h3>
                    <p className="col-start-1 text-sm leading-6 text-fg-muted sm:col-start-2">{c.summary}</p>
                    <span
                      aria-hidden="true"
                      className="row-arrow col-start-2 row-start-1 text-fg-subtle sm:col-start-3"
                    >
                      →
                    </span>
                  </Link>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section aria-labelledby="try-heading" className="home-section">
        <div className="home-width grid items-end gap-10 lg:grid-cols-2 lg:gap-16">
          <SectionHeading id="try-heading" title="Ready to try GoSQLX?">
            Get started in under a minute with a single command.
          </SectionHeading>
          <div className="reveal min-w-0">
            <ReproduceSnippet command="go get github.com/ajitpratap0/GoSQLX" what="install command" />
            <div className="mt-4 flex flex-wrap gap-3">
              <Button href="/docs/getting-started">Try GoSQLX</Button>
              <Button href="/benchmarks" variant="ghost">View Benchmarks</Button>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
