'use client';

import { useRef, type CSSProperties } from 'react';
import { useScrollProgress } from '@/components/ui/useScrollProgress';

/**
 * Two parse times on one clock, moved by scrolling. Both bars grow at the same
 * speed and the faster parser stops first, so its bar is as much shorter as it is faster.
 */
export function SpeedBars({ gosqlx, other }: { gosqlx: number; other: number }) {
  const ref = useRef<HTMLSpanElement>(null);
  useScrollProgress(ref, { mode: 'enter' });
  const max = Math.max(gosqlx, other);

  return (
    <span ref={ref} aria-hidden="true" className="mt-2.5 block space-y-1">
      {[
        { ns: gosqlx, color: 'bg-brand' },
        { ns: other, color: 'bg-fg-subtle' },
      ].map(({ ns, color }) => (
        <span key={color} className="block h-1.5 overflow-hidden rounded-full" style={{ width: `${(ns / max) * 100}%` }}>
          <span
            className={`block h-full rounded-full ${color}`}
            style={{ '--scale': max / ns, transform: 'translateX(calc((min(1, var(--p, 1) * var(--scale)) - 1) * 100%))' } as CSSProperties}
          />
        </span>
      ))}
    </span>
  );
}
