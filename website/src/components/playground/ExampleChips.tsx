import { useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import { reducedMotion } from "@/lib/motion";
import { EXAMPLES, type Example } from "./examples";

type Edge = [left: number, right: number];

/** A length that goes through `stops` as --at goes from 0 to the last example. */
const along = (stops: number[]) =>
  `calc(${stops.map((x, i) => (i === 0 ? `${x}px` : `${x - stops[i - 1]}px * clamp(0, var(--at, 0) - ${i - 1}, 1)`)).join(" + ")})`;

/** The example queries. While the page scroll goes through them, one highlight travels from chip to chip. */
export function ExampleChips({ active, scrolled, onPick }: { active: Example | undefined; scrolled: boolean; onPick: (example: Example, index: number) => void }) {
  const row = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState<Edge[] | null>(null);
  const at = active ? EXAMPLES.indexOf(active) : -1;

  useLayoutEffect(() => {
    const el = row.current;
    if (!el) return;
    const measure = () => {
      setEdges([...el.querySelectorAll<HTMLElement>("button")].map((b) => [b.offsetLeft, b.offsetLeft + b.offsetWidth]));
    };
    const resized = new ResizeObserver(measure);
    for (const chip of el.children) resized.observe(chip);
    return () => {
      resized.disconnect();
    };
  }, []);

  // On a narrow screen the row follows, so the current example is always in sight.
  useLayoutEffect(() => {
    const el = row.current;
    const chip = el?.querySelectorAll<HTMLElement>("button")[at];
    if (!el || !chip) return;
    el.scrollTo({ left: chip.offsetLeft - (el.clientWidth - chip.offsetWidth) / 2, behavior: reducedMotion() ? "instant" : "smooth" });
  }, [at]);

  const travels = scrolled && edges !== null && at >= 0;
  return (
    <div ref={row} className="pg-scroll-x relative -mx-1 mt-3 flex max-w-full items-center gap-1 overflow-x-auto px-1" role="group" aria-label="Example queries">
      <span className="shrink-0 pr-1 text-sm text-fg-muted">Try</span>
      {travels && (
        <span
          aria-hidden="true"
          className="pg-try-mark"
          style={{ width: edges[edges.length - 1][1], "--left": along(edges.map((e) => e[0])), "--right": along(edges.map((e) => e[1])) } as CSSProperties}
        />
      )}
      {EXAMPLES.map((example, i) => (
        <button
          key={example.label}
          type="button"
          aria-pressed={i === at}
          onClick={() => {
            onPick(example, i);
          }}
          className={`pg-chip pressable relative inline-flex min-h-9 shrink-0 items-center rounded-lg px-3 text-sm text-fg-muted hover:text-fg aria-pressed:text-fg pointer-coarse:min-h-11 ${travels ? "" : "hover:bg-fg/[0.07] aria-pressed:bg-fg/[0.09]"}`}
        >
          {example.label}
        </button>
      ))}
    </div>
  );
}
