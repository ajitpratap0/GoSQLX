'use client';

import { useCallback, useEffect, useRef, type Dispatch, type RefObject } from 'react';
import { reducedMotion, spring } from '@/lib/motion';

/** Height of the fixed site header. */
const HEADER = 64;
/** Stiffness of the spring behind `--steps`. Hides the notches of a mouse wheel. */
const FOLLOW = 18;

const clamp = (value: number) => Math.min(1, Math.max(0, value));

interface Options {
  count: number;
  onStep: Dispatch<number>;
  /** Called when the page has come to rest. */
  onRest: () => void;
}

/**
 * Lets the page scroll drive a demo with steps, in both directions. `held` is
 * `position: sticky` inside `track`; every step gets an equal share of the
 * distance it holds still for. Sets on the track:
 * - `--steps`: 0 to `count`, how far the scroll has come, smoothed.
 * - `--pin-top`: where `held` sticks.
 * - `data-in-view`: the demo is in place and the page is at rest, so its
 *   StepTimer may run.
 *
 * Returns `go(step)` for clicks and timers. It moves the page to that step
 * while the demo stays in place, so scrolling on continues from there. Where
 * nothing sticks (reduced motion, very short screens) it only sets the step.
 */
export function useScrollSteps(track: RefObject<HTMLElement | null>, held: RefObject<HTMLElement | null>, options: Options) {
  const latest = useRef(options);
  const goer = useRef<Dispatch<number> | null>(null);
  useEffect(() => {
    latest.current = options;
  });

  useEffect(() => {
    const el = track.current;
    const pin = held.current;
    if (!el || !pin) return;

    let start = 0;
    let end = 0;
    let sticky = false;
    let shown = 0;
    let velocity = 0;
    let step = 0;
    let frame = 0;
    let previous = 0;

    const draw = () => {
      el.style.setProperty('--steps', (shown * latest.current.count).toFixed(4));
    };
    const setStep = (next: number) => {
      if (next === step) return;
      step = next;
      latest.current.onStep(next);
    };
    const target = () => clamp((window.scrollY - start) / (end - start));
    const inPlace = () => {
      if (sticky) return window.scrollY >= start - 1 && window.scrollY <= end + 1;
      const box = el.getBoundingClientRect();
      return box.top < window.innerHeight * 0.45 && box.bottom > window.innerHeight * 0.55;
    };

    const tick = (now: number) => {
      const seconds = previous ? (now - previous) / 1000 : 0.016;
      previous = now;
      let moving = false;
      if (sticky) {
        const goal = target();
        const { count } = latest.current;
        setStep(Math.min(count - 1, Math.floor(goal * count)));
        const next = spring({ offset: shown - goal, velocity }, seconds, FOLLOW);
        moving = Math.abs(next.offset) > 0.0003 || Math.abs(next.velocity) > 0.005;
        velocity = moving ? next.velocity : 0;
        shown = moving ? goal + next.offset : goal;
        draw();
      }
      el.toggleAttribute('data-in-view', !moving && inPlace());
      if (moving) {
        frame = requestAnimationFrame(tick);
      } else {
        frame = 0;
        previous = 0;
        latest.current.onRest();
      }
    };
    const wake = () => {
      if (!frame) frame = requestAnimationFrame(tick);
    };

    const measure = () => {
      const screen = document.documentElement.clientHeight;
      const height = pin.offsetHeight;
      const spare = screen - HEADER - height;
      // A demo taller than the screen rests on the bottom edge, so its heading scrolls away first.
      const top = Math.round(spare >= 0 ? HEADER + spare / 2 : screen - height);
      el.style.setProperty('--pin-top', `${top}px`);
      const box = el.getBoundingClientRect();
      start = box.top + window.scrollY - top;
      end = start + box.height - height;
      sticky = !reducedMotion() && getComputedStyle(pin).position === 'sticky' && end - start > 1;
      if (!sticky) {
        shown = (step + 0.5) / latest.current.count;
        draw();
      }
      wake();
    };

    goer.current = (next) => {
      const { count } = latest.current;
      if (sticky) {
        // In place, the page can jump unseen: only the demo moves, and it does so smoothly.
        window.scrollTo({ top: start + ((next + 0.5) / count) * (end - start), behavior: inPlace() ? 'instant' : 'smooth' });
      } else {
        shown = (next + 0.5) / count;
        draw();
        setStep(next);
      }
      wake();
    };

    const resized = new ResizeObserver(measure);
    resized.observe(pin);
    resized.observe(document.body);
    window.addEventListener('scroll', wake, { passive: true });
    window.addEventListener('resize', measure);
    return () => {
      cancelAnimationFrame(frame);
      resized.disconnect();
      window.removeEventListener('scroll', wake);
      window.removeEventListener('resize', measure);
      goer.current = null;
    };
  }, [track, held]);

  return useCallback((step: number) => {
    goer.current?.(step);
  }, []);
}
