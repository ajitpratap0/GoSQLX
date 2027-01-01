'use client';

import { useCallback, useEffect, useRef, type Dispatch, type RefObject } from 'react';
import { reducedMotion, spring, type Motion } from '@/lib/motion';

/** Height of the fixed site header. */
const HEADER = 64;
/** Stiffness of the spring that takes the demo to where a click sent it. */
const SEEK = 11;
/** Stiffness of the marker's spring. Fast enough to stay with the scroll. */
const MARKER = 26;
/** How far past the border of a step the page has to be, in steps, so a finger at rest on it never flips back and forth. */
const GRIP = 0.12;
/** The least room between the header and what is held, in pixels. */
const EDGE = 8;
/** Milliseconds without a scroll event before the page counts as at rest. */
const REST = 200;

const clamp = (value: number, max = 1) => Math.min(max, Math.max(0, value));

/** Where the marker is after `steps` steps: on a tab for half of each step, and on its way for the other half. */
function markerAt(steps: number, count: number) {
  const at = clamp(steps - 0.5, count - 1);
  const t = clamp((at - Math.floor(at) - 0.25) * 2);
  return Math.floor(at) + t * t * (3 - 2 * t);
}

interface Options {
  count: number;
  onStep: Dispatch<number>;
  /** The step to show when nothing is held in place. Default 0. */
  rest?: number;
  /** Where it is held, in pixels from the top of the screen, for a demo the page opens with. By default it is centred. */
  top?: number;
}

/**
 * Lets the page scroll take the visitor through every step or tab of a demo,
 * in both directions. `track` has the class `.scroll-track` and a `--count`;
 * `held`, its first child, has `.scroll-pin` and stays in place while the page
 * scrolls through the steps. Where it doesn't fit on the screen, what comes
 * before its child marked `data-pin-from` scrolls away first. Sets on the track:
 * - `--steps`: 0 to `count`, how far the scroll has come.
 * - `--at`: where the marker of the current tab is (`.marker` reads it).
 * - `data-in-view`: in place, and the page is at rest, so a StepTimer may run.
 *
 * Returns `go(step)` for clicks, keys and timers. It moves the page to that
 * step while the demo stays in place, so scrolling on continues from there.
 * Where nothing is held (reduced motion, very short screens) it only sets the step.
 */
export function useScrollSteps(track: RefObject<HTMLElement | null>, held: RefObject<HTMLElement | null>, options: Options) {
  const latest = useRef(options);
  const goer = useRef<((step: number, stiffness: number) => void) | null>(null);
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
    /** Not known until the first measurement. */
    let step = -1;
    /** The distance still to go after a click. Zero while the page scrolls. */
    let behind: Motion = { offset: 0, velocity: 0 };
    let softness = SEEK;
    let marker = 0;
    let markerSpeed = 0;
    let scrolled = 0;
    let frame = 0;
    let previous = 0;
    let rest = 0;

    const steps = () => clamp((window.scrollY - start) / (end - start)) * latest.current.count;
    const setStep = (next: number) => {
      if (next === step) return;
      step = next;
      latest.current.onStep(next);
    };
    const inPlace = () => {
      if (sticky) return window.scrollY >= start - 1 && window.scrollY <= end + 1;
      const box = el.getBoundingClientRect();
      return box.top < window.innerHeight * 0.45 && box.bottom > window.innerHeight * 0.55;
    };

    const tick = (now: number) => {
      const seconds = previous ? Math.min(0.05, (now - previous) / 1000) : 0.016;
      previous = now;
      const { count } = latest.current;
      const resting = now - scrolled > REST;
      let goal = step;
      let moving = false;
      if (sticky) {
        const at = steps();
        if (at > step + 1 + GRIP || at < step - GRIP) setStep(clamp(Math.floor(at), count - 1));
        behind = spring(behind, seconds, softness);
        moving = Math.abs(behind.offset) > 0.002 || Math.abs(behind.velocity) > 0.02;
        if (!moving) behind = { offset: 0, velocity: 0 };
        el.style.setProperty('--steps', (at + behind.offset).toFixed(4));
        // At rest the marker never stays between two tabs.
        if (!resting) goal = markerAt(at, count);
      }
      const next = spring({ offset: marker - goal, velocity: markerSpeed }, seconds, sticky && resting ? SEEK : MARKER);
      const gliding = Math.abs(next.offset) > 0.001 || Math.abs(next.velocity) > 0.01;
      marker = gliding ? goal + next.offset : goal;
      markerSpeed = gliding ? next.velocity : 0;
      el.style.setProperty('--at', marker.toFixed(4));
      if (moving || gliding) {
        frame = requestAnimationFrame(tick);
      } else {
        frame = 0;
        previous = 0;
      }
    };
    const wake = () => {
      if (!frame) frame = requestAnimationFrame(tick);
    };
    const settle = () => {
      el.toggleAttribute('data-in-view', inPlace());
      wake();
    };
    const onScroll = () => {
      scrolled = performance.now();
      el.removeAttribute('data-in-view');
      window.clearTimeout(rest);
      rest = window.setTimeout(settle, REST + 20);
      wake();
    };

    const measure = () => {
      const screen = document.documentElement.clientHeight;
      const height = pin.offsetHeight;
      const spare = screen - HEADER - height;
      // Not the bounding box: that includes the travel of what is still coming in.
      const from = pin.querySelector<HTMLElement>(':scope > [data-pin-from]');
      const above = spare < 0 && from ? from.offsetTop : 0;
      const top = latest.current.top ?? Math.round(HEADER - above + Math.max(EDGE, (spare + above) / 2));
      el.style.setProperty('--pin-top', `${top}px`);
      const box = el.getBoundingClientRect();
      start = box.top + window.scrollY - top;
      end = start + box.height - height;
      sticky = !reducedMotion() && getComputedStyle(pin).position === 'sticky' && end - start > 1;
      if (step < 0) {
        marker = sticky ? clamp(Math.floor(steps()), latest.current.count - 1) : latest.current.rest ?? 0;
        setStep(marker);
      }
      if (!sticky) {
        el.style.setProperty('--steps', String(step + 0.5));
      }
      onScroll();
    };

    goer.current = (next, stiffness) => {
      if (step < 0) measure();
      softness = stiffness;
      if (sticky) {
        const from = steps() + behind.offset;
        const place = inPlace();
        // In place, the page can jump unseen: only the demo moves, and it does so smoothly.
        window.scrollTo({ top: start + ((next + 0.5) / latest.current.count) * (end - start), behavior: place ? 'instant' : 'smooth' });
        if (place) {
          behind = { offset: from - steps(), velocity: behind.velocity };
          setStep(next);
          // The jump is not scrolling: the marker glides straight to the tab.
          scrolled = 0;
        }
      } else {
        el.style.setProperty('--steps', String(next + 0.5));
        setStep(next);
      }
      wake();
    };

    // Measuring forces layout, so nothing happens until the demo is a screen away.
    const resized = new ResizeObserver(measure);
    const near = new IntersectionObserver(([entry]) => {
      if (!entry.isIntersecting) return;
      near.disconnect();
      measure();
      resized.observe(pin);
      resized.observe(document.body);
      window.addEventListener('scroll', onScroll, { passive: true });
      window.addEventListener('resize', measure);
    }, { rootMargin: '100%' });
    near.observe(el);
    return () => {
      cancelAnimationFrame(frame);
      window.clearTimeout(rest);
      near.disconnect();
      resized.disconnect();
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('resize', measure);
      goer.current = null;
    };
  }, [track, held]);

  return useCallback((step: number, stiffness = SEEK) => {
    goer.current?.(step, stiffness);
  }, []);
}
