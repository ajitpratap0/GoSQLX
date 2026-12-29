'use client';
import { useRef, useState, type KeyboardEvent, type PointerEvent } from "react";

const MIN = 25;
const MAX = 75;
const START = 50;

/** Drag, or focus and use the arrow keys, to share the width between the panes. Double-click resets. */
export function SplitHandle() {
  const ref = useRef<HTMLDivElement>(null);
  const [split, setSplit] = useState(START);

  const apply = (value: number) => {
    const next = Math.min(MAX, Math.max(MIN, value));
    // Set on the panes' container, so dragging does not render the playground again.
    ref.current?.parentElement?.style.setProperty("--split", `${next}%`);
    setSplit(next);
  };

  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const box = ref.current?.parentElement?.getBoundingClientRect();
    if (!box || !e.currentTarget.hasPointerCapture(e.pointerId)) return;
    apply(((e.clientX - box.left) / box.width) * 100);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const next = { ArrowLeft: split - 5, ArrowRight: split + 5, Home: MIN, End: MAX }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    apply(next);
  };

  return (
    <div
      ref={ref}
      role="separator"
      aria-orientation="vertical"
      aria-label="Resize the panes"
      aria-valuenow={Math.round(split)}
      aria-valuemin={MIN}
      aria-valuemax={MAX}
      tabIndex={0}
      onPointerDown={(e) => {
        e.preventDefault();
        e.currentTarget.setPointerCapture(e.pointerId);
      }}
      onPointerMove={onPointerMove}
      onDoubleClick={() => {
        apply(START);
      }}
      onKeyDown={onKeyDown}
      className="pg-split hidden lg:block"
    />
  );
}
