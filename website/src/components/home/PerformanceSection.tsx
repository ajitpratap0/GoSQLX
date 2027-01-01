import Link from 'next/link';
import { BENCH_ENV, PARSE_BENCHMARKS, formatOps, opsPerSec } from '@/data/metrics';
import { LatencyBars } from './LatencyBars';
import { ReproduceSnippet } from './ReproduceSnippet';
import { SectionHeading } from './SectionHeading';

const [simpleSelect] = PARSE_BENCHMARKS;
const complexQuery = PARSE_BENCHMARKS[PARSE_BENCHMARKS.length - 1];

const rows = PARSE_BENCHMARKS.map((b) => ({
  name: b.name,
  ns: b.nsPerOp,
  ops: formatOps(opsPerSec(b.nsPerOp)),
}));

export function PerformanceSection() {
  return (
    <section aria-labelledby="performance-heading" className="home-section">
      <div className="home-width">
        <SectionHeading id="performance-heading" title="Parse times in nanoseconds">
          A simple SELECT takes {simpleSelect.nsPerOp} ns. A query with a join, a filter, ordering and a limit takes{' '}
          {complexQuery.nsPerOp.toLocaleString('en-US')} ns.
        </SectionHeading>

        <div className="mt-10 grid gap-10 lg:grid-cols-[1fr_22rem] lg:gap-16">
          <LatencyBars rows={rows} />
          <div className="reveal min-w-0">
            <h3 className="text-base font-semibold text-fg">Run it yourself</h3>
            <p className="mb-4 mt-2 text-sm text-fg-muted">
              Parse stage only (not tokenize or end-to-end), {BENCH_ENV.hardware}, {BENCH_ENV.goVersion}. Source: {BENCH_ENV.source}.
            </p>
            <ReproduceSnippet command={BENCH_ENV.command} />
            <Link href="/benchmarks" className="link-arrow -mb-3 mt-2 inline-flex min-h-11 items-center text-sm text-accent hover:underline">
              All benchmarks
            </Link>
          </div>
        </div>
      </div>
    </section>
  );
}
