'use client';

import { useEffect, useRef, type RefObject } from 'react';
import { reducedMotion } from '@/lib/motion';

/** Where the element is on the page. Unlike its bounding box, this leaves out the travel of a `.reveal` around it. */
function pageTop(el: HTMLElement) {
  let top = 0;
  for (let at: Element | null = el; at instanceof HTMLElement; at = at.offsetParent) top += at.offsetTop;
  return top;
}

export interface ScrollProgressOptions {
  /** Called with the progress whenever it changes. */
  onProgress?: (progress: number) => void;
  /** Progress to show when the visitor asked for less motion. Default 1. */
  rest?: number;
}

/**
 * Ties an element to the scroll position, forwards and backwards. It sets the
 * CSS variable `--p` (0 to 1) on the element, so CSS can do the drawing.
 * Progress is how far the element has come from the bottom of the screen to its
 * middle. It is exactly where the page is, never a moment behind, so it moves
 * as one with the `.reveal` blocks around it. `--p` is unset in the server
 * HTML: write `var(--p, 1)` to show the finished state without JavaScript.
 *
 * For a demo with tabs or steps, use `useScrollSteps`.
 */
export function useScrollProgress(ref: RefObject<HTMLElement | null>, { onProgress, rest = 1 }: ScrollProgressOptions = {}) {
  const report = useRef(onProgress);
  useEffect(() => {
    report.current = onProgress;
  });

  useEffect(() => {
    const el = ref.current;
    if (!el) return;

    let start = 0;
    let end = 0;
    let shown = -1;
    let frame = 0;

    const follow = () => {
      frame = 0;
      const linked = !reducedMotion() && end - start > 1;
      const value = linked ? Math.min(1, Math.max(0, (window.scrollY - start) / (end - start))) : rest;
      if (value === shown) return;
      shown = value;
      el.style.setProperty('--p', value.toFixed(5));
      report.current?.(value);
    };
    const wake = () => {
      frame ||= requestAnimationFrame(follow);
    };
    const measure = () => {
      const screen = document.documentElement.clientHeight;
      const top = pageTop(el);
      start = top - screen * 0.95;
      end = Math.min(top - screen * 0.55, document.documentElement.scrollHeight - screen);
      follow();
    };

    // Measuring forces layout, so nothing happens until the demo is a screen away.
    const resized = new ResizeObserver(measure);
    const near = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      near.disconnect();
      measure();
      resized.observe(el);
      resized.observe(document.body);
      window.addEventListener('scroll', wake, { passive: true });
      window.addEventListener('resize', measure);
    }, { rootMargin: '100%' });
    near.observe(el);
    return () => {
      cancelAnimationFrame(frame);
      near.disconnect();
      resized.disconnect();
      window.removeEventListener('scroll', wake);
      window.removeEventListener('resize', measure);
    };
  }, [ref, rest]);
}
