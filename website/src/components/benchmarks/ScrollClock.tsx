'use client';

import { useRef, type ReactNode } from 'react';
import { useScrollProgress } from '@/components/ui/useScrollProgress';

/** Runs the bars inside it from 0 to `max` nanoseconds as the visitor scrolls, and shows the time reached. */
export function ScrollClock({ max, children }: { max: number; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const clock = useRef<HTMLSpanElement>(null);
  const time = (progress: number) => `${Math.round(progress * max).toLocaleString('en-US')} ns`;

  useScrollProgress(ref, {
    mode: 'enter',
    onProgress: (p) => {
      if (clock.current) clock.current.textContent = time(p);
    },
  });

  return (
    <div ref={ref}>
      {children}
      <p className="mt-6 text-xs text-fg-muted">
        Shorter is faster.
        <span className="motion-reduce:hidden">
          {' '}Scrolling runs the clock:{' '}
          <span
            ref={clock}
            aria-hidden="true"
            // Room for the last number from the start, so the line never wraps midway.
            style={{ minWidth: `${time(1).length}ch` }}
            className="stat-number inline-block whitespace-nowrap text-fg"
          >
            {time(1)}
          </span>
        </span>
      </p>
    </div>
  );
}
