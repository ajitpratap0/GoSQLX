'use client';

import { useLayoutEffect, type RefObject } from 'react';

/**
 * Keeps one mark beside the release being read. Scrolling moves it through the
 * list in both directions; pointing at or focusing a row calls it there, and it
 * returns to the reading position afterwards.
 *
 * Rows carry `data-row`. The list must be positioned, because the mark is placed
 * at each row's offset within it. changelog.module.css (.mark) does the moving.
 */
export function useReadingMark(
  listRef: RefObject<HTMLElement | null>,
  markRef: RefObject<HTMLElement | null>,
  version: unknown,
) {
  useLayoutEffect(() => {
    const root = listRef.current;
    const el = markRef.current;
    if (!root || !el) return;
    const rows = [...root.querySelectorAll<HTMLElement>('[data-row]')];
    let called: HTMLElement | null = null;
    let current: HTMLElement | undefined;
    let raf = 0;

    const update = () => {
      raf = 0;
      // The reading line travels down the screen with the page, so the first row
      // is reached at the top of the page and the last one at the bottom.
      const range = document.documentElement.scrollHeight - window.innerHeight;
      const line = window.innerHeight * Math.min(1, window.scrollY / Math.max(1, range));
      const y = line - root.getBoundingClientRect().top;
      const next = called ?? rows.findLast((row) => row.offsetTop <= y) ?? rows.at(0);
      if (next === current) return;
      current = next;
      el.toggleAttribute('data-placed', next !== undefined);
      if (next) el.style.transform = `translateY(${next.offsetTop}px)`;
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    const replace = () => {
      current = undefined;
      schedule();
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

    update();
    window.addEventListener('scroll', schedule, { passive: true });
    // Row offsets change with the width, a font swap or a new row.
    const resized = new ResizeObserver(replace);
    resized.observe(root);
    root.addEventListener('pointerover', callByPointer);
    root.addEventListener('pointerleave', release);
    root.addEventListener('focusin', call);
    root.addEventListener('focusout', release);
    return () => {
      window.removeEventListener('scroll', schedule);
      resized.disconnect();
      root.removeEventListener('pointerover', callByPointer);
      root.removeEventListener('pointerleave', release);
      root.removeEventListener('focusin', call);
      root.removeEventListener('focusout', release);
      if (raf) cancelAnimationFrame(raf);
    };
  }, [listRef, markRef, version]);
}
