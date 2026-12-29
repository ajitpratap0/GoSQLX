'use client';

import { useEffect, useRef, type RefObject } from 'react';
import { reducedMotion, spring } from '@/lib/motion';

/** Where the reading line starts on the screen, in pixels: the header and half a row. */
const LINE_START = 160;
/**
 * Where it ends, as a share of the screen height. Rows below this are still
 * rising (.reveal), and the footer lifts the last row above it.
 */
const LINE_END = 0.5;

/** 0 to 1 between two rows. Flat at both ends, so the mark slows down beside each row. */
const between = (share: number) => share * share * (3 - 2 * share);

/**
 * One mark beside the release being read. Its place follows directly from the
 * scroll position, in both directions. Pointing at or focusing a row calls it
 * there on the site's spring, and it returns the same way when the pointer
 * leaves or the page scrolls on.
 *
 * Rows carry `data-row`. Render it next to the list, in a box of the same height,
 * because it takes each row's offset within the list. `version` changes with the rows.
 */
export function ReadingMark({ listRef, version }: { listRef: RefObject<HTMLElement | null>; version: string }) {
  const markRef = useRef<HTMLSpanElement>(null);
  /** Where the mark is drawn. Outlives a filter change, so the mark travels to its new place. */
  const drawn = useRef({ top: 0, visible: false });

  useEffect(() => {
    const root = listRef.current;
    const mark = markRef.current;
    if (!root || !mark) return;
    const rows = [...root.querySelectorAll<HTMLElement>('[data-row]')];
    if (rows.length === 0) {
      mark.style.opacity = '0';
      drawn.current.visible = false;
      return;
    }
    const still = reducedMotion();
    let tops: number[] = [];
    let called: HTMLElement | null = null;
    let travelling = drawn.current.visible && !still;
    let velocity = 0;
    let previous = 0;
    let raf = 0;

    const reading = () => {
      // The reading line travels down the screen with the page, so the first row
      // is reached at the top of the page and the last one at the bottom. It starts
      // below the header, so the mark is never hidden there.
      const range = document.documentElement.scrollHeight - window.innerHeight;
      const progress = Math.min(1, Math.max(0, window.scrollY / Math.max(1, range)));
      const line = LINE_START + (window.innerHeight * LINE_END - LINE_START) * progress;
      const y = line - root.getBoundingClientRect().top;
      const next = tops.findIndex((top) => top > y);
      if (next === 0) return tops[0];
      if (next === -1) return tops[tops.length - 1];
      const from = tops[next - 1];
      const share = (y - from) / (tops[next] - from);
      return from + (tops[next] - from) * (still ? Math.round(share) : between(share));
    };

    const update = (now: number) => {
      raf = 0;
      const goal = called ? called.offsetTop : reading();
      let top = goal;
      if (travelling) {
        const elapsed = previous ? now - previous : 16;
        const next = spring({ offset: drawn.current.top - goal, velocity }, elapsed / 1000);
        velocity = next.velocity;
        travelling = Math.abs(next.offset) > 0.2 || Math.abs(velocity) > 4;
        if (travelling) top = goal + next.offset;
      }
      if (travelling) {
        previous = now;
        schedule();
      } else {
        previous = 0;
        velocity = 0;
      }
      drawn.current = { top, visible: true };
      mark.style.transform = `translateY(${top.toFixed(2)}px)`;
      mark.style.opacity = '1';
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    const aim = (row: HTMLElement | null) => {
      if (row === called) return;
      called = row;
      travelling = !still;
      schedule();
    };
    const call = (event: Event) => {
      aim(event.target instanceof Element ? event.target.closest<HTMLElement>('[data-row]') : null);
    };
    const release = () => {
      aim(null);
    };
    // A resting pointer must not hold the mark while its row scrolls away. Focus
    // does hold it, because focusing a row can itself scroll the page.
    const onScroll = () => {
      if (!called?.contains(document.activeElement)) release();
      schedule();
    };
    // `pointermove`, because the others also fire when rows scroll under a resting
    // pointer. Touch has no hover: a tap would leave the mark stuck on the tapped row.
    const callByPointer = (event: PointerEvent) => {
      if (event.pointerType !== 'touch') call(event);
    };

    // Reports once when it starts, then when the width or the font changes.
    const resized = new ResizeObserver(() => {
      tops = rows.map((row) => row.offsetTop);
      schedule();
    });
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
    <div aria-hidden="true" className="pointer-events-none absolute inset-y-0 -left-3 w-0.5 lg:-left-6">
      <span ref={markRef} data-mark="" className="absolute top-0 mt-6 h-6 w-full rounded-full bg-brand opacity-0" />
    </div>
  );
}
