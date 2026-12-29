'use client';

import { useEffect, useRef, useState, type RefObject } from 'react';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';

/**
 * One mark beside the release being read. Scrolling moves it through the list in
 * both directions; pointing at or focusing a row calls it there, and it returns
 * to the reading position afterwards.
 *
 * Rows carry `data-row`. Render it next to the list, in a box of the same height,
 * because it takes each row's offset within the list. `version` changes with the rows.
 */
export function ReadingMark({ listRef, version }: { listRef: RefObject<HTMLElement | null>; version: string }) {
  const boxRef = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState<number>();
  useMoveOnChange(boxRef, top);

  useEffect(() => {
    const root = listRef.current;
    if (!root) return;
    const rows = [...root.querySelectorAll<HTMLElement>('[data-row]')];
    let called: HTMLElement | null = null;
    let raf = 0;

    const update = () => {
      raf = 0;
      // The reading line travels down the screen with the page, so the first row
      // is reached at the top of the page and the last one at the bottom.
      const range = document.documentElement.scrollHeight - window.innerHeight;
      const line = window.innerHeight * Math.min(1, window.scrollY / Math.max(1, range));
      const y = line - root.getBoundingClientRect().top;
      const row = called ?? rows.findLast((r) => r.offsetTop <= y) ?? rows.at(0);
      setTop(row?.offsetTop);
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    const call = (event: Event) => {
      called = event.target instanceof Element ? event.target.closest<HTMLElement>('[data-row]') : null;
      schedule();
    };
    const release = () => {
      called = null;
      schedule();
    };
    // Touch has no hover: a tap would leave the mark stuck on the tapped row.
    const callByPointer = (event: PointerEvent) => {
      if (event.pointerType !== 'touch') call(event);
    };

    // Reports once when it starts, then when the width, the font or the rows change.
    const resized = new ResizeObserver(schedule);
    resized.observe(root);
    window.addEventListener('scroll', schedule, { passive: true });
    root.addEventListener('pointerover', callByPointer);
    root.addEventListener('pointerleave', release);
    root.addEventListener('focusin', call);
    root.addEventListener('focusout', release);
    return () => {
      resized.disconnect();
      window.removeEventListener('scroll', schedule);
      root.removeEventListener('pointerover', callByPointer);
      root.removeEventListener('pointerleave', release);
      root.removeEventListener('focusin', call);
      root.removeEventListener('focusout', release);
      if (raf) cancelAnimationFrame(raf);
    };
  }, [listRef, version]);

  return (
    <div ref={boxRef} aria-hidden="true" className="pointer-events-none absolute inset-y-0 -left-3 w-0.5 lg:-left-6">
      {top !== undefined && (
        <span data-move="mark" style={{ top }} className="absolute mt-6 h-6 w-full rounded-full bg-brand" />
      )}
    </div>
  );
}
