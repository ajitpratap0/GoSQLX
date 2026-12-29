'use client';

import { useCallback, useEffect, useRef, type RefObject } from 'react';
import { reducedMotion, spring } from '@/lib/motion';

/** Height of the fixed site header. */
const HEADER = 64;
/** Stiffness of the spring that follows the scroll position. Hides the steps of a mouse wheel. */
const FOLLOW = 24;
/** A click covers a long way at once, so its spring is softer. */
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

export interface ScrollProgressOptions {
  /**
   * `pin`: the element is a `.scroll-track` whose first child is a `.scroll-pin`.
   * Progress is how far the page has scrolled while the pin holds still.
   * `enter`: progress is how far the element has come from the bottom of the
   * screen to its middle, where `useInView` starts its step timers.
   */
  mode: 'pin' | 'enter';
  /**
   * Called with the progress whenever it changes. `goal` is where a click is
   * taking it, otherwise the same as `progress`: use it for state such as the
   * active step, so a click doesn't run through every step on the way.
   */
  onProgress?: (progress: number, goal: number) => void;
  /** Progress to show when the visitor asked for less motion, or the screen is too short to pin. Default 1. */
  rest?: number;
  /** In `enter` mode, the progress that scrolling alone leads to. The rest is up to `seek`. Default 1. */
  until?: number;
}

/**
 * Ties an element to the scroll position, forwards and backwards. It sets the
 * CSS variable `--p` (0 to 1) on the element, so CSS can do the drawing.
 *
 * Returns `seek(progress)` for clicks, taps, keys and step timers. A pinned
 * demo moves the page to that point, so scrolling on from there continues the
 * same demo. In `enter` mode the page stays, and the demo keeps that progress
 * until it has left the bottom of the screen. `--p` is unset in
 * the server HTML: write `var(--p, 1)` to show the finished state without JavaScript.
 */
export function useScrollProgress(ref: RefObject<HTMLElement | null>, { mode, onProgress, rest = 1, until = 1 }: ScrollProgressOptions) {
  const report = useRef(onProgress);
  const seeker = useRef<((progress: number, stiffness: number) => void) | null>(null);

  useEffect(() => {
    report.current = onProgress;
  });

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const pin = mode === 'pin' ? (el.firstElementChild as HTMLElement | null) : null;

    let start = 0;
    let end = 0;
    let pinStart = 0;
    let pinEnd = 0;
    let linked = false;
    let shown = -1;
    let velocity = 0;
    let seeking: number | null = null;
    let softness = SEEK;
    /** Where `seek` left a demo in `enter` mode. */
    let held: number | null = null;

    const show = (value: number) => {
      if (value === shown) return;
      shown = value;
      el.style.setProperty('--p', value.toFixed(5));
      report.current?.(value, seeking ?? value);
    };

    const target = () => {
      if (window.scrollY < start) held = null;
      return held ?? clamp((window.scrollY - start) / (end - start)) * until;
    };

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
        el.style.setProperty('--pin-bottom', `${Math.round(screen - pinTop - height)}px`);
        pinStart = top - pinTop;
        pinEnd = pinStart + box.height - height;
        // The first and last step hold while the pin glides in and out.
        const glide = parseFloat(getComputedStyle(el).getPropertyValue('--pin-glide')) || 0;
        start = pinStart + glide / 2;
        end = pinEnd - glide;
        linked = getComputedStyle(pin).position === 'sticky';
      } else {
        start = top - screen * 0.95;
        end = Math.min(top - screen * 0.55, document.documentElement.scrollHeight - screen);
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
      // Scrolling on takes over from a click.
      if (seeking !== null && Math.abs(goal - seeking) > 0.002) seeking = null;
      const next = spring({ offset: shown - goal, velocity }, elapsed / 1000, seeking === null ? FOLLOW : softness);
      const arrived = Math.abs(next.offset) < 0.0002 && Math.abs(next.velocity) < 0.005;
      velocity = arrived ? 0 : next.velocity;
      show(arrived ? goal : goal + next.offset);
      if (arrived) seeking = null;
      return !arrived;
    };

    seeker.current = (progress, stiffness) => {
      if (shown < 0) measure();
      if (!linked) {
        show(progress);
        return;
      }
      softness = stiffness;
      if (!pin) {
        held = progress;
        seeking = progress;
        wake();
        return;
      }
      // While the demo is pinned the page can jump unseen; the demo itself still moves smoothly.
      const pinned = window.scrollY >= pinStart - 1 && window.scrollY <= pinEnd + 1;
      if (pinned) seeking = progress;
      window.scrollTo({ top: start + progress * (end - start), behavior: pinned ? 'instant' : 'smooth' });
      wake();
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
  }, [ref, mode, rest, until]);

  return useCallback((progress: number, stiffness = SEEK) => {
    seeker.current?.(progress, stiffness);
  }, []);
}
