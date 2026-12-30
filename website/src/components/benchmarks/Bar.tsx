import type { CSSProperties } from 'react';

/**
 * One horizontal bar. All bars in a chart follow the same scroll-driven clock
 * (`--p` from useScrollProgress) and each stops at its own value, so they reach
 * their ends in the order the parsers finish. The fill is as wide as its track
 * and slides, so its rounded end never stretches.
 */
export function Bar({ value, max, highlight = false }: { value: number | null; max: number; highlight?: boolean }) {
  const percent = value === null || max <= 0 ? 0 : (value / max) * 100;
  return (
    <div aria-hidden="true" className="bench-track">
      <div
        className={`bench-fill ${highlight ? 'bg-brand' : 'bg-fg-subtle'}`}
        style={{ '--value': percent.toFixed(2) } as CSSProperties}
      />
    </div>
  );
}
