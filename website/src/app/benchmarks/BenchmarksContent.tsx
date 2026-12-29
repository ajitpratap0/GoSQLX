import type { ReactNode } from 'react';
import Link from 'next/link';
import { Button } from '@/components/ui/Button';
import { HighlightedCode } from '@/components/ui/CodeBlock';
import { SectionHeading } from '@/components/home/SectionHeading';
import { Bar } from '@/components/benchmarks/Bar';
import { CompetitorExplorer } from '@/components/benchmarks/CompetitorExplorer';
import { Disclosure } from '@/components/benchmarks/Disclosure';
import { ScrollClock } from '@/components/benchmarks/ScrollClock';
import { BENCH_ENV, PARSE_BENCHMARKS, formatOps, opsPerSec } from '@/data/metrics';
import { COMPETITOR_RUN, competitorResult } from '@/data/competitor-metrics';
import './benchmarks.css';

const REPO = 'https://github.com/ajitpratap0/GoSQLX';
const link = 'text-accent underline underline-offset-2';

const [simpleSelect] = PARSE_BENCHMARKS;
const slowestParse = Math.max(...PARSE_BENCHMARKS.map((b) => b.nsPerOp));

const { parsers, hardware, method } = COMPETITOR_RUN;
const measuredOn = COMPETITOR_RUN.generatedAt.slice(0, 10);

const queries = COMPETITOR_RUN.queries.map((q) => ({
  id: q.id,
  name: q.name,
  sql: <HighlightedCode code={q.sql} lang="sql" label={`SQL for ${q.name}`} />,
  ns: parsers.map((p) => {
    const r = competitorResult(q.id, p.id);
    return r?.supported ? r.nsPerOp : null;
  }),
}));

const explorerParsers = parsers.map(({ id, name }) => ({ id, name }));

const formatNs = (ns: number) => `${Math.round(ns).toLocaleString('en-US')} ns`;

function Code({ children }: { children: ReactNode }) {
  return <code className="whitespace-nowrap rounded bg-fg/[0.06] px-1 py-0.5 font-mono text-xs text-fg">{children}</code>;
}

/** Hardware, versions and date behind one set of numbers. */
function RunFacts({ facts, motion = 'reveal' }: { facts: [string, ReactNode][]; motion?: 'reveal' | 'leaves' }) {
  return (
    <dl className={`${motion} mt-6 flex flex-wrap gap-x-10 gap-y-4 text-sm`}>
      {facts.map(([term, detail]) => (
        <div key={term}>
          <dt className="text-xs text-fg-subtle">{term}</dt>
          <dd className="mt-1 text-fg">{detail}</dd>
        </div>
      ))}
    </dl>
  );
}

const reproduceSteps: { title: string; command: string; note: ReactNode }[] = [
  {
    title: 'Parse stage',
    command: BENCH_ENV.command,
    note: `Summarise the ${BENCH_ENV.runs} runs with benchstat to get the median.`,
  },
  {
    title: 'Comparison with other parsers, end to end',
    command: `cd benchmarks/compare && ${method.command}`,
    note: (
      <>
        Needs CGO for pg_query_go. Summarise with benchstat. <Code>task bench:publish</Code> runs this and writes
        results/latest.json and latest.txt.
      </>
    ),
  },
  {
    title: 'CI regression check, not a measurement',
    command: 'go test -run TestPerformanceRegression ./pkg/sql/parser/',
    note: 'Compares against the loose ceilings in the baselines file. Skipped under the race detector.',
  },
];

const methodology: ReactNode[] = [
  <>The parse-stage figures start from SQL that is already split into tokens and end at the syntax tree. They leave out tokenizing.</>,
  <>The comparison figures cover the whole path, from SQL text to syntax tree.</>,
  <>Parse-stage source: {BENCH_ENV.source}, run with <Code>-benchmem</Code>.</>,
  <>The race detector is off during benchmarks because it adds 3{'\u2013'}5x overhead. CI runs the tests with it on.</>,
  <>Object pooling is on for every run, as it is in production.</>,
  <>The CI regression baseline is a deliberately loose ceiling for slower shared runners. It is not a measurement.</>,
];

const sources: { label: string; text: string; href: string }[] = [
  { label: 'Parse benchmark', text: BENCH_ENV.benchFile, href: `${REPO}/blob/main/${BENCH_ENV.benchFile}` },
  { label: 'CI baselines', text: BENCH_ENV.baselinesFile, href: `${REPO}/blob/main/${BENCH_ENV.baselinesFile}` },
  { label: 'Comparison harness', text: 'benchmarks/compare', href: `${REPO}/tree/main/benchmarks/compare` },
  { label: 'CI runs', text: 'Competitor Benchmarks workflow', href: `${REPO}/actions/workflows/bench-compare.yml` },
];

export function BenchmarksContent() {
  return (
    <>
      <section className="home-width pb-16 pt-10 sm:pb-20 sm:pt-16">
        <div className="leaves grid gap-x-16 gap-y-6 lg:grid-cols-[1.25fr_1fr] lg:items-end">
          <h1 className="text-display font-bold text-fg text-balance" style={{ letterSpacing: '-0.035em' }}>
            SQL parser benchmarks you can rerun
          </h1>
          <div>
            <p className="max-w-xl text-base text-fg-muted text-pretty sm:text-lg">
              GoSQLX parses a simple SELECT in {simpleSelect.nsPerOp} ns on an {BENCH_ENV.hardware}, or{' '}
              {formatOps(opsPerSec(simpleSelect.nsPerOp))} statements a second. That is the parse stage only. The command
              behind every figure is on this page.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <Button href="#competitors" variant="primary">Compare parsers</Button>
              <Button href="#reproduce" variant="ghost">Run the benchmarks</Button>
            </div>
          </div>
        </div>
      </section>

      <section aria-labelledby="parse-heading" className="home-section">
        <div className="home-width">
          <SectionHeading id="parse-heading" title="Parse stage by query type">
            Time to turn a tokenized query into a syntax tree. Tokenizing is not included.
          </SectionHeading>
          <RunFacts
            motion="leaves"
            facts={[
              ['Hardware', BENCH_ENV.hardware],
              ['Go version', BENCH_ENV.goVersion],
              ['Statistic', `Median of ${BENCH_ENV.runs} runs`],
              ['Measured', BENCH_ENV.measuredOn],
            ]}
          />

          <div className="mt-10">
            <ScrollClock max={slowestParse}>
              <ul className="space-y-6">
                {/* On screen when the page opens, so only the bars come in with the scroll. */}
                {PARSE_BENCHMARKS.map((b) => (
                  <li key={b.name} className="leaves grid gap-x-8 gap-y-2 sm:grid-cols-[1fr_auto] lg:grid-cols-[17rem_1fr_13rem] lg:items-center">
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-fg">{b.name}</p>
                      <p className="mt-0.5 font-mono text-xs text-fg-muted">{b.query}</p>
                    </div>
                    <div className="order-last sm:col-span-2 lg:order-none lg:col-span-1">
                      <Bar value={b.nsPerOp} max={slowestParse} highlight />
                    </div>
                    <p className="stat-number flex items-baseline gap-4 text-sm text-fg-muted sm:justify-between">
                      <span className="text-fg">{formatNs(b.nsPerOp)}</span>
                      <span>{formatOps(opsPerSec(b.nsPerOp))} ops/sec</span>
                    </p>
                  </li>
                ))}
              </ul>
            </ScrollClock>
          </div>

          <div className="reveal -mb-3 mt-8">
            <Disclosure summary="Show the table with CI limits">
              <div className="overflow-x-auto overscroll-x-contain" tabIndex={0} role="region" aria-label="Parse benchmark table (scrollable)">
                <table className="bench-table min-w-[40rem]">
                  <caption className="sr-only">GoSQLX parse benchmarks</caption>
                  <thead>
                    <tr>
                      <th scope="col">Benchmark</th>
                      <th scope="col">Query</th>
                      <th scope="col">{BENCH_ENV.hardware} (median)</th>
                      <th scope="col">CI limit, not a measurement</th>
                    </tr>
                  </thead>
                  <tbody>
                    {PARSE_BENCHMARKS.map((b) => (
                      <tr key={b.name}>
                        <th scope="row">{b.name}</th>
                        <td>{b.query}</td>
                        <td className="font-mono whitespace-nowrap">
                          {b.nsPerOp} ns/op ({formatOps(opsPerSec(b.nsPerOp))} ops/sec)
                        </td>
                        <td className="font-mono whitespace-nowrap">&le; {b.ciBaselineNs} ns/op</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Disclosure>
          </div>
        </div>
      </section>

      {/* Every number comes from the committed harness JSON (#673). */}
      <section id="competitors" aria-labelledby="competitors-heading" className="home-section">
        <div className="home-width">
          <SectionHeading id="competitors-heading" title="Compared with other Go parsers">
            Time from SQL text to syntax tree. This run includes tokenizing and used a different machine, so don&apos;t
            compare it with the parse-stage figures above.
          </SectionHeading>
          <RunFacts
            facts={[
              ['Hardware', `${hardware.cpu} (${hardware.goos}/${hardware.goarch})`],
              ['Go version', COMPETITOR_RUN.goVersion],
              ['Statistic', `${method.statistic === 'median' ? 'Median' : method.statistic} of ${method.count} runs`],
              ['Measured', measuredOn],
              ['Commit', <code key="commit" className="font-mono">{COMPETITOR_RUN.commit.slice(0, 7)}</code>],
            ]}
          />

          <CompetitorExplorer parsers={explorerParsers} queries={queries} />

          <p className="reveal mt-10 max-w-3xl text-sm text-fg-muted text-pretty">
            <strong className="text-fg">Read with care.</strong> {COMPETITOR_RUN.caveat} See also the{' '}
            <Link href="/compare/" className={link}>feature comparison</Link>.
          </p>

          <div className="reveal -mb-3 mt-8">
            <Disclosure summary={`Show all ${queries.length} queries in a table`}>
              <div className="overflow-x-auto overscroll-x-contain" tabIndex={0} role="region" aria-label="Parser comparison table (scrollable)">
                <table className="bench-table min-w-[52rem]">
                  <caption className="sr-only">Median nanoseconds per statement, end to end, lower is faster</caption>
                  <thead>
                    <tr>
                      <th scope="col">Query</th>
                      {parsers.map((p) => (
                        <th key={p.id} scope="col">{p.name}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {queries.map((q) => {
                      const fastest = Math.min(...q.ns.filter((n) => n !== null));
                      return (
                        <tr key={q.id}>
                          <th scope="row">{q.name}</th>
                          {q.ns.map((ns, i) => (
                            <td key={parsers[i].id} className="whitespace-nowrap">
                              {ns === null ? (
                                'not supported'
                              ) : (
                                <span className={`font-mono ${ns === fastest ? 'font-semibold text-fg' : ''}`}>{formatNs(ns)}</span>
                              )}
                            </td>
                          ))}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <p className="mt-3 text-xs text-fg-muted">Lower is faster. The fastest parser for each query is in bold.</p>
            </Disclosure>
            <Disclosure summary="Show library versions and dialects">
              <ul className="space-y-3 text-sm text-fg-muted">
                {parsers.map((p) => (
                  <li key={p.id} className="wrap-anywhere">
                    <span className="font-medium text-fg">{p.name}</span>, {p.dialect}
                    <br />
                    <code className="font-mono text-xs">{p.module}</code> {p.version}
                  </li>
                ))}
              </ul>
            </Disclosure>
          </div>
        </div>
      </section>

      <section id="reproduce" aria-labelledby="reproduce-heading" className="home-section">
        <div className="home-width">
          <SectionHeading id="reproduce-heading" title="Run them yourself">
            Clone the repository, then run these commands. Absolute numbers depend on your hardware, so compare ratios
            instead of raw times.
          </SectionHeading>

          <div className="mt-10 grid gap-12 lg:grid-cols-[1fr_22rem] lg:gap-16">
            <ol className="min-w-0 space-y-8">
              {reproduceSteps.map((step) => (
                <li key={step.title} className="reveal">
                  <h3 className="mb-3 text-base font-semibold text-fg">{step.title}</h3>
                  <HighlightedCode code={step.command} lang="bash" label={`${step.title} command`} />
                  <p className="mt-2 text-sm text-fg-muted">{step.note}</p>
                </li>
              ))}
            </ol>
            <div className="min-w-0">
              <h3 className="reveal text-base font-semibold text-fg">How they were measured</h3>
              <ul className="mt-3 list-disc space-y-3 pl-5 text-sm text-fg-muted marker:text-fg-subtle">
                {methodology.map((item, i) => (
                  <li key={i} className="reveal">{item}</li>
                ))}
              </ul>
              <h3 className="reveal mt-8 text-base font-semibold text-fg">Source files</h3>
              <ul className="mt-3 space-y-3 text-sm text-fg-muted">
                {sources.map((s) => (
                  <li key={s.href} className="reveal wrap-anywhere">
                    {s.label}
                    <br />
                    <a href={s.href} className={link}>{s.text}</a>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          <div className="reveal mt-16 flex flex-wrap items-center gap-x-6 gap-y-4 border-t border-border pt-8">
            <p className="text-base text-fg">Ready to use GoSQLX in your project?</p>
            <div className="flex flex-wrap gap-3">
              <Button href="/docs/getting-started/" variant="primary">Get Started</Button>
              <Button href="/playground/" variant="ghost">Try Playground</Button>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
