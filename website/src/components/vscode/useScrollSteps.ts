'use client';

import { useCallback, useEffect, useRef, type Dispatch, type RefObject } from 'react';
import { reducedMotion, spring } from '@/lib/motion';

/** Height of the fixed site header. */
const HEADER = 64;
/** Milliseconds without a scroll event before the page counts as at rest. */
const REST = 200;

const clamp = (value: number) => Math.min(1, Math.max(0, value));

type Ref = RefObject<HTMLElement | null>;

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
 * - `--steps`: 0 to `count`, exactly how far the scroll has come. Only after
 *   `go` it travels there on a spring.
 * - `--pin-top`: where `held` sticks. `--pin-height` and `--lead`: its height,
 *   and that of the part above `demo`, for the reveal in the CSS.
 * - `data-in-view`: the demo is in place and the page is at rest, so its
 *   StepTimer may run.
 *
 * Returns `go(step)` for clicks and timers. It moves the page to that step
 * while the demo stays in place, so scrolling on continues from there. Where
 * nothing sticks (reduced motion, very short screens) it only sets the step.
 */
export function useScrollSteps(track: Ref, held: Ref, demo: Ref, options: Options) {
  const latest = useRef(options);
  const goer = useRef<Dispatch<number> | null>(null);
  useEffect(() => {
    latest.current = options;
  });

  useEffect(() => {
    const el = track.current;
    const pin = held.current;
    const body = demo.current;
    if (!el || !pin || !body) return;

    let start = 0;
    let end = 0;
    let sticky = false;
    let shown = 0;
    let velocity = 0;
    /** On its way to where `go` sent it. */
    let seeking = false;
    let rest = 0;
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
      frame = 0;
      if (sticky) {
        const goal = target();
        const { count } = latest.current;
        setStep(Math.min(count - 1, Math.floor(goal * count)));
        const next = spring({ offset: shown - goal, velocity }, seconds);
        seeking &&= Math.abs(next.offset) > 0.0003 || Math.abs(next.velocity) > 0.005;
        velocity = seeking ? next.velocity : 0;
        shown = seeking ? goal + next.offset : goal;
        draw();
      }
      if (seeking) frame = requestAnimationFrame(tick);
      else previous = 0;
    };
    const wake = () => {
      if (!frame) frame = requestAnimationFrame(tick);
      el.removeAttribute('data-in-view');
      window.clearTimeout(rest);
      rest = window.setTimeout(() => {
        el.toggleAttribute('data-in-view', inPlace());
        latest.current.onRest();
      }, REST);
    };

    const measure = () => {
      const screen = document.documentElement.clientHeight;
      const height = pin.offsetHeight;
      const spare = screen - HEADER - height;
      // A demo taller than the screen rests on the bottom edge, so its heading scrolls away first.
      const top = Math.round(spare >= 0 ? HEADER + spare / 2 : screen - height);
      el.style.setProperty('--pin-top', `${top}px`);
      el.style.setProperty('--pin-height', `${height}px`);
      el.style.setProperty('--lead', `${body.offsetTop}px`);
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
        // In place, the page can jump unseen: only the demo moves, and it does so on a spring.
        seeking = inPlace();
        window.scrollTo({ top: start + ((next + 0.5) / count) * (end - start), behavior: seeking ? 'instant' : 'smooth' });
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
      window.clearTimeout(rest);
      resized.disconnect();
      window.removeEventListener('scroll', wake);
      window.removeEventListener('resize', measure);
      goer.current = null;
    };
  }, [track, held, demo]);

  return useCallback((step: number) => {
    goer.current?.(step);
  }, []);
}
