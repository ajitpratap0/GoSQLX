'use client';

import { useCallback, useEffect, useRef, type RefObject } from 'react';
import { reducedMotion } from '@/lib/motion';

/** Height of the fixed site header. */
const HEADER = 64;
/** How quickly the shown progress catches up with the scroll position. Hides the steps of a mouse wheel. */
const FOLLOW_MS = 70;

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

/** Holds a scroll-driven `.marker` on each cell for most of the way, and moves it in between. */
export function settle(position: number) {
  const cell = Math.floor(position);
  const t = clamp((position - cell - 0.3) / 0.4);
  return cell + t * t * (3 - 2 * t);
}

export interface ScrollProgressOptions {
  /**
   * `pin`: the element is a `.scroll-track` whose first child is a `.scroll-pin`.
   * Progress is how far the page has scrolled while the pin holds still.
   * `enter`: progress is how far the element has come from the bottom of the
   * screen to its middle.
   */
  mode: 'pin' | 'enter';
  /** Called with the progress whenever it changes. Use it for state such as the active step. */
  onProgress?: (progress: number) => void;
  /** Progress to show when the visitor asked for less motion, or the screen is too short to pin. Default 1. */
  rest?: number;
}

/**
 * Ties an element to the scroll position, forwards and backwards. It sets the
 * CSS variable `--p` (0 to 1) on the element, so CSS can do the drawing.
 *
 * Returns `seek(progress)` for clicks, taps and keys. It moves the page to that
 * point, so scrolling on from there continues the same demo. `--p` is unset in
 * the server HTML: write `var(--p, 1)` to show the finished state without JavaScript.
 */
export function useScrollProgress(ref: RefObject<HTMLElement | null>, { mode, onProgress, rest = 1 }: ScrollProgressOptions) {
  const report = useRef(onProgress);
  const seeker = useRef<((progress: number) => void) | null>(null);

  useEffect(() => {
    report.current = onProgress;
  });

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const pin = mode === 'pin' ? (el.firstElementChild as HTMLElement | null) : null;

    let start = 0;
    let end = 0;
    let linked = false;
    let shown = -1;

    const show = (value: number) => {
      if (value === shown) return;
      shown = value;
      el.style.setProperty('--p', value.toFixed(4));
      report.current?.(value);
    };

    const target = () => clamp((window.scrollY - start) / (end - start));

    const measure = () => {
      const screen = document.documentElement.clientHeight;
      const box = el.getBoundingClientRect();
      const top = box.top + window.scrollY;
      if (pin) {
        const height = pin.offsetHeight;
        const spare = screen - HEADER - height;
        // A pin taller than the screen rests on the bottom edge, so its heading scrolls away first.
        const pinTop = spare >= 0 ? HEADER + spare / 2 : screen - height;
        el.style.setProperty('--pin-top', `${Math.round(pinTop)}px`);
        start = top - pinTop;
        end = start + box.height - height;
        linked = getComputedStyle(pin).position === 'sticky';
      } else {
        start = top - screen * 0.9;
        end = Math.min(top - Math.max(HEADER, (screen - box.height) / 2), document.documentElement.scrollHeight - screen);
        linked = !reducedMotion();
      }
      linked &&= end - start > 1;
      if (!linked) show(shown < 0 ? rest : shown);
      else if (shown < 0) show(target());
      else wake();
    };

    const follow = (elapsed: number) => {
      if (!linked) return false;
      const goal = target();
      const next = goal + (shown - goal) * Math.exp(-elapsed / FOLLOW_MS);
      const arrived = Math.abs(goal - next) < 0.001;
      show(arrived ? goal : next);
      return !arrived;
    };

    seeker.current = (progress) => {
      if (shown < 0) measure();
      if (!linked) {
        show(progress);
        return;
      }
      // While the demo is pinned the page can jump unseen; the demo itself still moves smoothly.
      const pinned = window.scrollY >= start - 1 && window.scrollY <= end + 1;
      window.scrollTo({ top: start + progress * (end - start), behavior: pinned ? 'instant' : 'smooth' });
    };

    // Measuring forces layout, so nothing happens until the demo is a screen away.
    const resized = new ResizeObserver(measure);
    const near = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      near.disconnect();
      measure();
      followers.add(follow);
      resized.observe(pin ?? el);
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
  }, [ref, mode, rest]);

  return useCallback((progress: number) => {
    seeker.current?.(progress);
  }, []);
}
