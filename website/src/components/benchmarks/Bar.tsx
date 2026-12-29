/**
 * One horizontal bar. The fill is as wide as its track and slides to its value,
 * so its rounded end never stretches and only a transform changes.
 */
export function Bar({ value, max, highlight = false }: { value: number | null; max: number; highlight?: boolean }) {
  const pct = value === null || max <= 0 ? 0 : (value / max) * 100;
  return (
    <div aria-hidden="true" className="bench-track">
      <div
        className={`bench-fill ${highlight ? 'bg-brand' : 'bg-fg-subtle'}`}
        style={{ transform: `translateX(${(pct - 100).toFixed(2)}%)` }}
      />
    </div>
  );
}
