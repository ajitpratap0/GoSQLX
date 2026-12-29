'use client';

import { useEffect, useRef, useState, type RefObject } from 'react';
import { useMoveOnChange } from '@/components/ui/useMoveOnChange';

/** Where the reading line starts on the screen, in pixels: the header and half a row. */
const LINE_START = 160;
/**
 * Where it ends, as a share of the screen height. Rows below this are still
 * rising (.reveal), and the footer lifts the last row above it.
 */
const LINE_END = 0.6;

/**
 * One mark beside the release being read. Scrolling moves it through the list in
 * both directions; pointing at or focusing a row calls it there, and it returns
 * to the reading position when the pointer leaves or the page scrolls on.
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
      // is reached at the top of the page and the last one at the bottom. It starts
      // below the header, so the row nearest to it never has its mark hidden there.
      const range = document.documentElement.scrollHeight - window.innerHeight;
      const progress = Math.min(1, Math.max(0, window.scrollY / Math.max(1, range)));
      const line = LINE_START + (window.innerHeight * LINE_END - LINE_START) * progress;
      const y = line - root.getBoundingClientRect().top;
      const nearest = (a: HTMLElement | null, b: HTMLElement) =>
        a && Math.abs(a.offsetTop - y) <= Math.abs(b.offsetTop - y) ? a : b;
      setTop((called ?? rows.reduce(nearest, null))?.offsetTop);
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    const call = (event: Event) => {
      const row = event.target instanceof Element ? event.target.closest<HTMLElement>('[data-row]') : null;
      if (row === called) return;
      called = row;
      schedule();
    };
    const release = () => {
      called = null;
      schedule();
    };
    // A resting pointer must not hold the mark while its row scrolls away. Focus
    // does hold it, because focusing a row can itself scroll the page.
    const onScroll = () => {
      if (!called?.contains(document.activeElement)) called = null;
      schedule();
    };
    // `pointermove`, because the others also fire when rows scroll under a resting
    // pointer. Touch has no hover: a tap would leave the mark stuck on the tapped row.
    const callByPointer = (event: PointerEvent) => {
      if (event.pointerType !== 'touch') call(event);
    };

    // Reports once when it starts, then when the width, the font or the rows change.
    const resized = new ResizeObserver(schedule);
    resized.observe(root);
    window.addEventListener('scroll', onScroll, { passive: true });
    root.addEventListener('pointermove', callByPointer);
    root.addEventListener('pointerleave', release);
    root.addEventListener('focusin', call);
    root.addEventListener('focusout', release);
    return () => {
      resized.disconnect();
      window.removeEventListener('scroll', onScroll);
      root.removeEventListener('pointermove', callByPointer);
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
