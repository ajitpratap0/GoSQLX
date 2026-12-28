'use client';

import { useEffect, useRef, type RefObject } from 'react';

/**
 * Runs an animation once, when its element is first scrolled into view.
 *
 * The server HTML shows the finished state, so content never depends on
 * JavaScript. `rewind` is called only while the element is still below the
 * fold (the visitor never sees a jump) and only when motion is welcome;
 * `play` follows when the element arrives on screen. `play` may return a
 * cleanup function. Both callbacks are taken from the first render, so they may
 * use only refs and state setters, not props or state values.
 */
export function useReplayOnView(
  ref: RefObject<HTMLElement | null>,
  rewind: () => void,
  play: () => (() => void) | undefined,
  threshold = 0.5,
) {
  const callbacks = useRef({ rewind, play });

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    if (el.getBoundingClientRect().top < window.innerHeight) return;

    callbacks.current.rewind();
    let cleanup: (() => void) | undefined;
    const observer = new IntersectionObserver(
      ([entry]) => {
        // Also play when a fast scroll or an anchor jump has already passed it.
        if (!entry.isIntersecting && entry.boundingClientRect.top > 0) return;
        observer.disconnect();
        cleanup = callbacks.current.play();
      },
      { threshold },
    );
    observer.observe(el);
    return () => {
      observer.disconnect();
      cleanup?.();
    };
  }, [ref, threshold]);
}
