'use client';

import { useLayoutEffect, useRef, type RefObject } from 'react';
import { EASE_OUT, MOVE, SWAP, reducedMotion } from '@/lib/motion';

interface Place {
  x: number;
  y: number;
}

/**
 * Moves elements to their new place after a render, instead of letting them jump.
 *
 * Mark each element with `data-move="<stable id>"` and keep its React key the
 * same between renders. New ids fade in. The container must be positioned
 * (`relative`), and the elements must not be `display: inline`.
 */
export function useMoveOnChange(container: RefObject<HTMLElement | null>, version: unknown) {
  const places = useRef<Map<string, Place> | null>(null);

  useLayoutEffect(() => {
    const root = container.current;
    if (!root) return;
    const before = places.current;
    const after = new Map<string, Place>();
    const animate = before !== null && !reducedMotion();
    const options = { duration: MOVE * 1000, easing: `cubic-bezier(${EASE_OUT.join(',')})` };

    const elements = [...root.querySelectorAll<HTMLElement>('[data-move]')];
    // Read everything first, then write, so the browser lays the page out once.
    const moves = elements.map((el) => {
      const id = el.dataset.move ?? '';
      const place = { x: el.offsetLeft, y: el.offsetTop };
      after.set(id, place);
      const old = before?.get(id);
      const running = animate && el.getAnimations().length > 0 ? new DOMMatrix(getComputedStyle(el).transform) : null;
      return { el, old, dx: (old?.x ?? 0) - place.x + (running?.m41 ?? 0), dy: (old?.y ?? 0) - place.y + (running?.m42 ?? 0) };
    });
    places.current = after;
    if (!animate) return;

    for (const { el, old, dx, dy } of moves) {
      if (!old) {
        el.animate({ opacity: [0, 1] }, { ...options, duration: SWAP * 1000 });
      } else if (Math.abs(dx) > 0.5 || Math.abs(dy) > 0.5) {
        el.getAnimations().forEach((a) => {
          a.cancel();
        });
        el.animate({ transform: [`translate(${dx}px, ${dy}px)`, 'none'] }, options);
      }
    }
  }, [container, version]);
}
