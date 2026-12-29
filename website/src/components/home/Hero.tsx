import Link from 'next/link';
import {
  PROJECT,
  HEADLINE_OPS_PER_SEC,
  HEADLINE_CAPTION,
  formatOps,
  formatCount,
} from '@/data/metrics';
import { Button } from '@/components/ui/Button';
import { GitHubStarButton } from '@/components/home/GitHubStarButton';
import { IntroVideo } from '@/components/home/IntroVideo';
import { MiniPlayground } from '@/components/home/MiniPlayground';

export function Hero({ stars }: { stars: number | null }) {
  return (
    <section className="relative overflow-clip">
      {/* One light source above the demo; no blur filter, so it costs nothing to paint. */}
      <div
        className="pointer-events-none absolute inset-0"
        aria-hidden="true"
        style={{
          background:
            'radial-gradient(60rem 32rem at 78% 0%, color-mix(in srgb, var(--accent) calc(14% * var(--hero-glow-strength)), transparent), transparent)',
        }}
      />

      <div className="home-width relative pb-14 pt-10 sm:pb-20 sm:pt-16">
        <div className="leaves grid gap-x-16 gap-y-6 lg:grid-cols-[1.25fr_1fr] lg:items-end">
          <h1 className="text-display font-bold text-fg text-balance" style={{ letterSpacing: '-0.035em' }}>
            Parse SQL at the <span className="text-brand">speed of Go</span>
          </h1>

          <div>
            <p className="max-w-xl text-base text-fg-muted text-pretty sm:text-lg">
              Production-ready SQL parsing with zero-copy tokenization, object pooling, and multi-dialect support
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Button variant="primary" href="/docs/getting-started">
                Get Started
              </Button>
              <Button variant="ghost" href="/playground">
                Try Playground
              </Button>
              <GitHubStarButton stars={stars} />
            </div>
            <div className="mt-2">
              <IntroVideo />
            </div>
          </div>
        </div>

        <div className="leaves glass relative mt-10 overflow-hidden shadow-2xl shadow-accent/5">
          <MiniPlayground />
        </div>

        {/* Proof line: every figure comes from src/data/metrics.ts */}
        <ul aria-label="Project facts" className="leaves mt-6 flex flex-wrap gap-x-8 gap-y-2 text-sm text-fg-muted">
          <li>
            <Link href="/benchmarks" className="underline-offset-4 hover:text-fg hover:underline">
              <span className="font-mono text-fg">{formatOps(HEADLINE_OPS_PER_SEC)} ops/sec</span> ({HEADLINE_CAPTION})
            </Link>
          </li>
          <li>{PROJECT.dialectCount} dialects</li>
          <li>{PROJECT.lintRuleCount} lint rules</li>
          <li>{formatCount(PROJECT.testFunctions)} tests</li>
          <li>
            <Link href="/changelog" className="link-arrow underline-offset-4 hover:text-fg hover:underline">
              {PROJECT.version} release notes
            </Link>
          </li>
        </ul>
      </div>
    </section>
  );
}
