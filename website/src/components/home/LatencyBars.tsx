'use client';

import { useRef, useState } from 'react';
import { useReplayOnView } from '@/components/ui/useReplayOnView';

export interface LatencyRow {
  name: string;
  ns: number;
  ops: string;
}

/** One real nanosecond is drawn as this many: a 1,000 ns parse takes two seconds on screen. */
const SLOWDOWN = 2_000_000;

/**
 * Bars that grow at one constant speed, so each finishes when its parse would,
 * slowed down by SLOWDOWN. Length and duration both show the measured latency.
 */
export function LatencyBars({ rows }: { rows: LatencyRow[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [done, setDone] = useState(true);
  useReplayOnView(
    ref,
    () => {
      setDone(false);
    },
    () => {
      setDone(true);
      return undefined;
    },
    0.4,
  );

  const max = Math.max(...rows.map((r) => r.ns));

  return (
    <div>
      <div
        ref={ref}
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
              <div className="h-full" style={{ width: `${(row.ns / max) * 100}%` }}>
                <div
                  className="h-full rounded-full bg-brand"
                  style={{
                    transform: done ? 'none' : 'translateX(-101%)',
                    transition: done ? `transform ${(row.ns * SLOWDOWN) / 1e6}ms linear` : 'none',
                  }}
                />
              </div>
            </div>
          </div>
        ))}
      </div>
      <p className="mt-5 text-xs text-fg-muted">
        Shorter is faster. The bars fill {SLOWDOWN.toLocaleString('en-US')} times slower than the real parse.
      </p>
    </div>
  );
}
