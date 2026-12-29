'use client';

import { useRef, type CSSProperties } from 'react';
import { useScrollProgress } from '@/components/ui/useScrollProgress';

export interface LatencyRow {
  name: string;
  ns: number;
  ops: string;
}

/**
 * Bars that share one clock, moved by scrolling. Each bar stops growing when its
 * parse is done, so length and finishing order both show the measured latency.
 */
export function LatencyBars({ rows }: { rows: LatencyRow[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const clock = useRef<HTMLSpanElement>(null);
  const max = Math.max(...rows.map((r) => r.ns));
  const time = (progress: number) => `${Math.round(progress * max).toLocaleString('en-US')} ns`;

  useScrollProgress(ref, {
    mode: 'enter',
    onProgress: (p) => {
      if (clock.current) clock.current.textContent = time(p);
    },
  });

  return (
    <div ref={ref}>
      <div
        role="img"
        aria-label={`GoSQLX parse-stage latency: ${rows.map((r) => `${r.name} ${r.ns} nanoseconds, ${r.ops} operations per second`).join('; ')}`}
        className="space-y-5"
      >
        {rows.map((row) => (
          <div key={row.name}>
            <div className="mb-2 flex items-baseline justify-between gap-4 text-sm">
              <span className="text-fg">{row.name}</span>
              <span className="stat-number text-fg-muted">
                <span className="text-fg">{row.ns.toLocaleString('en-US')} ns</span>
                <span className="ml-4 hidden sm:inline">{row.ops}/s</span>
              </span>
            </div>
            <div className="h-2 overflow-hidden rounded-full bg-fg/[0.07]">
              <div className="h-full overflow-hidden rounded-full" style={{ width: `${(row.ns / max) * 100}%` }}>
                <div
                  className="h-full rounded-full bg-brand"
                  style={{
                    '--scale': max / row.ns,
                    transform: 'translateX(calc((min(1, var(--p, 1) * var(--scale)) - 1) * 100%))',
                  } as CSSProperties}
                />
              </div>
            </div>
          </div>
        ))}
      </div>
      <p className="mt-5 text-xs text-fg-muted">
        Shorter is faster. Scrolling runs the clock:{' '}
        <span ref={clock} aria-hidden="true" className="stat-number text-fg">{time(1)}</span>
      </p>
    </div>
  );
}
