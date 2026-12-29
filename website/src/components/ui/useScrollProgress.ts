'use client';

import { useCallback, useEffect, useRef, type RefObject } from 'react';
import { reducedMotion, spring } from '@/lib/motion';

/** Height of the fixed site header. */
const HEADER = 64;
/** Stiffness of the spring that takes a demo to where `seek` sent it. */
const SEEK = 11;

/** Calls every tracked demo once per frame, from one listener, while any of them is catching up. */
const followers = new Set<(elapsed: number) => boolean>();
let frame = 0;
let previous = 0;

function tick(now: number) {
  const elapsed = previous ? now - previous : 16;
  previous = now;
  let moving = false;
  for (const follow of followers) moving = follow(elapsed) || moving;
  frame = moving ? requestAnimationFrame(tick) : 0;
  if (!moving) previous = 0;
}

function wake() {
  if (!frame) frame = requestAnimationFrame(tick);
}

const clamp = (value: number) => Math.min(1, Math.max(0, value));

/** Where the element is on the page. Unlike its bounding box, this leaves out the travel of a `.reveal` around it. */
function pageTop(el: HTMLElement) {
  let top = 0;
  for (let at: Element | null = el; at instanceof HTMLElement; at = at.offsetParent) top += at.offsetTop;
  return top;
}

export interface ScrollProgressOptions {
  /**
   * Called with the progress whenever it changes. `goal` is where a click is
   * taking it, otherwise the same as `progress`: use it for state such as the
   * active step, so a click doesn't run through every step on the way.
   */
  onProgress?: (progress: number, goal: number) => void;
  /** Progress to show when the visitor asked for less motion. Default 1. */
  rest?: number;
  /** For a demo with steps: it needs longer, so it ends when it is centred on the screen. */
  steps?: boolean;
}

/**
 * Ties an element to the scroll position, forwards and backwards. It sets the
 * CSS variable `--p` (0 to 1) on the element, so CSS can do the drawing.
 * Progress is how far the element has come from the bottom of the screen to its
 * middle. It is exactly where the page is, never a moment behind, so it moves
 * as one with the `.reveal` blocks around it.
 *
 * Returns `seek(progress)` for clicks, taps, keys and step timers. The page
 * stays where it is, and scrolling on, or back, continues from that progress. `--p` is unset in the server HTML: write `var(--p, 1)`
 * to show the finished state without JavaScript.
 */
export function useScrollProgress(ref: RefObject<HTMLElement | null>, { onProgress, rest = 1, steps = false }: ScrollProgressOptions = {}) {
  const report = useRef(onProgress);
  const seeker = useRef<((progress: number, stiffness: number) => void) | null>(null);

  useEffect(() => {
    report.current = onProgress;
  });

  useEffect(() => {
    const el = ref.current;
    if (!el) return;

    let start = 0;
    let end = 0;
    let linked = false;
    let shown = -1;
    let velocity = 0;
    /** On its way to where `seek` sent it. */
    let seeking = false;
    let softness = SEEK;
    /** Where the page was at the last `seek`, and the progress it asked for. */
    let anchor: { at: number; progress: number } | null = null;

    const show = (value: number) => {
      if (value === shown) return;
      shown = value;
      el.style.setProperty('--p', value.toFixed(5));
      report.current?.(value, seeking ? target() : value);
    };

    /** How far the page has come: 0 where the demo starts, 1 where it ends, more after that. */
    const travelled = () => (window.scrollY - start) / (end - start);

    const target = () => {
      const scrolled = travelled();
      if (scrolled <= 0) anchor = null;
      if (!anchor) return clamp(scrolled);
      // The start stays where it was, and what is before the anchor is stretched to meet it.
      // What is left after it always gets at least half the usual distance.
      const { at, progress } = anchor;
      if (scrolled <= at) return progress * (scrolled / at);
      return progress + (1 - progress) * clamp((scrolled - at) / Math.max(1 - at, 0.5));
    };

    const measure = () => {
      const screen = document.documentElement.clientHeight;
      const top = pageTop(el);
      start = top - screen * (steps ? 0.8 : 0.95);
      end = steps ? top + el.offsetHeight / 2 - (screen + HEADER) / 2 : top - screen * 0.55;
      end = Math.min(end, document.documentElement.scrollHeight - screen);
      linked = !reducedMotion();
      linked &&= end - start > 1;
      if (!linked) show(shown < 0 ? rest : shown);
      else if (shown < 0) show(target());
      else wake();
    };

    const follow = (elapsed: number) => {
      if (!linked) return false;
      const goal = target();
      if (!seeking) {
        show(goal);
        return false;
      }
      const next = spring({ offset: shown - goal, velocity }, elapsed / 1000, softness);
      const arrived = Math.abs(next.offset) < 0.0002 && Math.abs(next.velocity) < 0.005;
      velocity = arrived ? 0 : next.velocity;
      show(arrived ? goal : goal + next.offset);
      if (arrived) seeking = false;
      return !arrived;
    };

    seeker.current = (progress, stiffness) => {
      if (shown < 0) measure();
      if (!linked) {
        show(progress);
        return;
      }
      softness = stiffness;
      anchor = { at: travelled(), progress };
      seeking = true;
      wake();
    };

    // Measuring forces layout, so nothing happens until the demo is a screen away.
    const resized = new ResizeObserver(measure);
    const near = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      near.disconnect();
      measure();
      followers.add(follow);
      resized.observe(el);
      resized.observe(document.body);
      window.addEventListener('scroll', wake, { passive: true });
      window.addEventListener('resize', measure);
    }, { rootMargin: '100%' });
    near.observe(el);
    return () => {
      near.disconnect();
      resized.disconnect();
      followers.delete(follow);
      window.removeEventListener('scroll', wake);
      window.removeEventListener('resize', measure);
      seeker.current = null;
    };
  }, [ref, rest, steps]);

  return useCallback((progress: number, stiffness = SEEK) => {
    seeker.current?.(progress, stiffness);
  }, []);
}
